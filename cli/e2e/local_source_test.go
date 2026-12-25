//go:build e2e

package e2e

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

// The local source: one command surface over an offline vault. No
// server, no pairing, no grants, no approval round — the secret never
// leaves the machine except as an injected value for a child process.

const localSecret = "{{API_KEY_localref42}}"

// assertNoLocalLeak is assertNoLeak for the local fixture: the secret
// must not appear in any output, in any of its common encodings.
func assertNoLocalLeak(t *testing.T, where string, outputs ...string) {
	t.Helper()
	encodings := []string{
		localSecret,
		base64.StdEncoding.EncodeToString([]byte(localSecret)),
		strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(localSecret)), "="),
		base64.URLEncoding.EncodeToString([]byte(localSecret)),
		hex.EncodeToString([]byte(localSecret)),
	}
	for _, enc := range encodings {
		for _, out := range outputs {
			if strings.Contains(out, enc) {
				t.Fatalf("%s leaked the local fixture secret (%q…): %.120q", where, enc[:12], out)
			}
		}
	}
}

// localEnv points the CLI at a private data directory and keyring.
func localEnv(home, keyringDir string, extra ...string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"KEYREF_HOME=" + home,
		"KEYREF_KEYRING_DIR=" + keyringDir,
	}
	return append(env, extra...)
}

// localRun drives the real CLI binary with a given environment and stdin.
func localRun(t *testing.T, env []string, stdin string, args ...string) cliRun {
	t.Helper()
	cmd := exec.Command(cliBin, args...)
	cmd.Env = env
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal("could not start the local test CLI")
	}
	return cliRun{stdout: out.String(), stderr: errBuf.String(), code: code}
}

func localHome(t *testing.T) (home, keyringDir string, env []string) {
	t.Helper()
	root := t.TempDir()
	home = filepath.Join(root, "home")
	keyringDir = filepath.Join(root, "keyring")
	return home, keyringDir, localEnv(home, keyringDir)
}

func TestLocalSourceLifecycle(t *testing.T) {
	home, _, env := localHome(t)

	// The source list names both sources, with the local one active.
	list := localRun(t, env, "", "source", "list")
	if list.code != 0 {
		t.Fatalf("source list exit %d: %s", list.code, list.stderr)
	}
	if !strings.Contains(list.stdout, "local") || !strings.Contains(list.stdout, "sync") {
		t.Fatalf("source list:\n%s", list.stdout)
	}
	if !strings.Contains(list.stdout, "(default)") {
		t.Fatalf("the local source is not the default:\n%s", list.stdout)
	}

	// init creates the vault and keeps the key in the keyring.
	init := localRun(t, env, "", "init")
	if init.code != 0 {
		t.Fatalf("init exit %d: %s", init.code, init.stderr)
	}
	if _, err := os.Stat(filepath.Join(home, "local.db")); err != nil {
		t.Fatalf("no vault file: %v", err)
	}

	// set stores the secret read from stdin; the output never carries it.
	set := localRun(t, env, localSecret, "set", "my-ref")
	if set.code != 0 {
		t.Fatalf("set exit %d: %s", set.code, init.stderr)
	}
	if strings.Contains(set.stdout, localSecret) || strings.Contains(set.stderr, localSecret) {
		t.Fatalf("set leaked the secret: %q %q", set.stdout, set.stderr)
	}

	// get shows a mask, never the value.
	get := localRun(t, env, "", "get", "my-ref")
	if get.code != 0 {
		t.Fatalf("get exit %d: %s", get.code, get.stderr)
	}
	if strings.Contains(get.stdout, localSecret) {
		t.Fatalf("get leaked the secret: %q", get.stdout)
	}
	if !strings.Contains(get.stdout, "masked:") || !strings.Contains(get.stdout, "my-ref") {
		t.Fatalf("get output:\n%s", get.stdout)
	}

	// The JSON view carries the mask and the size, not the value.
	getJSON := localRun(t, env, "", "get", "my-ref", "--format", "json")
	if getJSON.code != 0 {
		t.Fatalf("get --format json exit %d: %s", getJSON.code, getJSON.stderr)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(getJSON.stdout), &doc); err != nil {
		t.Fatalf("get --format json is not JSON: %v (%q)", err, getJSON.stdout)
	}
	if doc["ref"] != "my-ref" || doc["masked"] == "" {
		t.Fatalf("get --format json = %v", doc)
	}
	if _, ok := doc["value"]; ok {
		t.Fatalf("the JSON view carries a value field: %v", doc)
	}

	// --reveal is the explicit plaintext path, and it is byte-exact.
	reveal := localRevealRun(t, env, "get", "my-ref", "--reveal")
	if reveal.code != 0 {
		t.Fatalf("get --reveal exit %d: %s", reveal.code, reveal.stderr)
	}
	if reveal.stdout != localSecret {
		t.Fatalf("get --reveal = %q, want %q", reveal.stdout, localSecret)
	}

	// --reveal and --format json are mutually exclusive.
	both := localRun(t, env, "", "get", "my-ref", "--reveal", "--format", "json")
	if both.code != 2 {
		t.Fatalf("get --reveal --format json exit %d, want 2", both.code)
	}

	// exec injects the value into the child and redacts it back out.
	ex := localRun(t, env, "", "exec", "--env", "K=my-ref", "--", helperBin, "print-env")
	if ex.code != 0 {
		t.Fatalf("exec exit %d: %s %s", ex.code, ex.stdout, ex.stderr)
	}
	if !strings.Contains(ex.stdout, "K=<redacted:my-ref>") {
		t.Fatalf("exec output is not redacted:\n%s", ex.stdout)
	}
	assertNoLocalLeak(t, "local exec", ex.stdout, ex.stderr)

	// The child's own exit code passes through.
	ex42 := localRun(t, env, "", "exec", "--env", "K=my-ref", "--", helperBin, "exit42")
	if ex42.code != 42 {
		t.Fatalf("exec exit code %d, want 42", ex42.code)
	}

	// An unknown ref is exit 11, in get and in exec alike.
	unknown := localRun(t, env, "", "get", "nope")
	if unknown.code != 11 {
		t.Fatalf("get of an unknown ref exit %d, want 11", unknown.code)
	}
	unknownExec := localRun(t, env, "", "exec", "--env", "K=nope", "--", helperBin, "print-env")
	if unknownExec.code != 11 {
		t.Fatalf("exec with an unknown ref exit %d, want 11", unknownExec.code)
	}

	// delete removes the entry.
	del := localRun(t, env, "", "delete", "my-ref")
	if del.code != 0 {
		t.Fatalf("delete exit %d: %s", del.code, del.stderr)
	}
	gone := localRun(t, env, "", "get", "my-ref")
	if gone.code != 11 {
		t.Fatalf("get after delete exit %d, want 11", gone.code)
	}
}

// Local list is served from the encrypted meta; the secret ciphertext is
// never decrypted (design §17.4).
func TestLocalSourceListShowsMetaWithoutSecret(t *testing.T) {
	home, _, env := localHome(t)
	if r := localRun(t, env, "", "init"); r.code != 0 {
		t.Fatalf("init exit %d: %s", r.code, r.stderr)
	}
	if r := localRun(t, env, localSecret, "set", "my-ref", "--description", "local entry"); r.code != 0 {
		t.Fatalf("set exit %d: %s", r.code, r.stderr)
	}

	list := localRun(t, env, "", "list")
	if list.code != 0 {
		t.Fatalf("list on a local source exit %d: %s", list.code, list.stderr)
	}
	if !strings.Contains(list.stdout, "my-ref") || !strings.Contains(list.stdout, "local") ||
		!strings.Contains(list.stdout, "MASKED") {
		t.Fatalf("local list output:\n%s", list.stdout)
	}
	assertNoLocalLeak(t, "local list", list.stdout, list.stderr)

	jsonList := localRun(t, env, "", "list", "--format", "json")
	if jsonList.code != 0 {
		t.Fatalf("list --format json exit %d: %s", jsonList.code, jsonList.stderr)
	}
	var entries []map[string]any
	if err := json.Unmarshal([]byte(jsonList.stdout), &entries); err != nil {
		t.Fatalf("list json: %v\n%s", err, jsonList.stdout)
	}
	if len(entries) != 1 {
		t.Fatalf("list json entries = %v", entries)
	}
	e := entries[0]
	if e["ref"] != "my-ref" || e["name"] != "my-ref" || e["description"] != "local entry" ||
		e["type"] != "secret" || e["vault"] != "local" || e["sensitivity"] != "standard" || e["injectable"] != true {
		t.Fatalf("local list entry = %v", e)
	}
	assertNoLocalLeak(t, "local list json", jsonList.stdout, jsonList.stderr)

	// Break only the secret ciphertext. The actual CLI must still read
	// both metadata formats, while exec must refuse to deliver a value.
	db, err := sql.Open("sqlite", filepath.Join(home, "local.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("UPDATE entries SET blob=zeroblob(32)"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"get", "my-ref"}, {"get", "my-ref", "--format", "json"},
		{"list"}, {"list", "--format", "json"},
	} {
		r := localRun(t, env, "", args...)
		if r.code != 0 || !strings.Contains(r.stdout, "my-ref") {
			t.Fatalf("metadata read depends on secret ciphertext: %v exit=%d", args, r.code)
		}
		assertNoLocalLeak(t, "metadata with corrupt secret", r.stdout, r.stderr)
	}
	broken := localRun(t, env, "", "exec", "--env", "K=my-ref", "--", helperBin, "print-env")
	if broken.code == 0 || strings.Contains(broken.stdout, "K=") {
		t.Fatal("exec accepted corrupt secret ciphertext or started the child")
	}

	// A local source without a vault explains how to create one.
	_, _, emptyEnv := localHome(t)
	missing := localRun(t, emptyEnv, "", "list")
	if missing.code == 0 || !strings.Contains(missing.stderr, "keyref init") {
		t.Fatalf("list without a vault: exit %d, %q", missing.code, missing.stderr)
	}
}

// The paired vault is read-only for the CLI, and it has no reveal path
// at all.
func TestPairedSourceRejectsWritesAndReveal(t *testing.T) {
	_, _, env := localHome(t)
	set := localRun(t, env, localSecret, "set", "my-ref", "--vault", "sync")
	if set.code != 2 {
		t.Fatalf("set on the paired vault exit %d, want 2", set.code)
	}
	if !strings.Contains(set.stderr, "read-only") {
		t.Fatalf("set did not explain itself: %q", set.stderr)
	}
	del := localRun(t, env, "", "delete", "my-ref", "--vault", "sync")
	if del.code != 2 {
		t.Fatalf("delete on the paired vault exit %d, want 2", del.code)
	}
	reveal := localRun(t, env, "", "get", "my-ref", "--reveal", "--vault", "sync")
	if reveal.code != 2 {
		t.Fatalf("get --reveal on the paired vault exit %d, want 2", reveal.code)
	}
}

func TestLocalExecWarnsWithoutBlockingOnCommandLists(t *testing.T) {
	_, _, env := localHome(t)
	if run := localRun(t, env, "", "init"); run.code != 0 {
		t.Fatalf("init exit %d: %s", run.code, run.stderr)
	}
	if run := localRun(t, env, localSecret, "set", "my-ref"); run.code != 0 {
		t.Fatalf("set exit %d: %s", run.code, run.stderr)
	}
	echo := localRun(t, env, "", "exec", "--env", "K=my-ref", "--", "echo", "$K")
	if echo.code != 0 || echo.stdout != "$K\n" || echo.stderr != "" {
		t.Fatalf("echo exit %d, stdout %q, stderr %q", echo.code, echo.stdout, echo.stderr)
	}
	assertNoLocalLeak(t, "echo", echo.stdout, echo.stderr)
	outputPath := filepath.Join(t.TempDir(), "consumer-input")
	write := localRunNoTTY(t, env, "exec", "--stdin", "my-ref", "--", "/usr/bin/tee", outputPath)
	if write.code != 0 || !strings.Contains(write.stderr, "Keep credential files out of agent context") || write.stdout != "<redacted:my-ref>\n" {
		t.Fatalf("local file writer did not succeed with a warning and redacted output (exit %d)", write.code)
	}
	assertNoLocalLeak(t, "local file writer", write.stdout, write.stderr)
	value, err := os.ReadFile(outputPath)
	if err != nil || !bytes.Equal(value, []byte(localSecret+"\n")) {
		t.Fatal("local file writer did not receive the expected fixture")
	}
	if run := localRun(t, env, localSecret, "set", "legacy-ref", "--expect-command", "neowind"); run.code != 0 {
		t.Fatalf("set item with a command list exit %d: %s", run.code, run.stderr)
	}
	get := localRun(t, env, "", "get", "legacy-ref")
	if get.code != 0 || !strings.Contains(get.stdout, `expected commands: ["neowind"]`) {
		t.Fatal("get did not display the expected commands")
	}
	list := localRun(t, env, "", "list", "--format", "json")
	if list.code != 0 || !strings.Contains(list.stdout, `"expected_commands"`) {
		t.Fatal("JSON list did not expose the expected commands")
	}
	other := localRunNoTTY(t, env, "exec", "--env", "K=legacy-ref", "--", helperBin, "print-env")
	if other.code != 0 || !strings.Contains(other.stdout, "K=<redacted:legacy-ref>") || !strings.Contains(other.stderr, "differs from the local credential's expected commands") {
		t.Fatalf("unlisted consumer did not succeed with a warning and redacted output (exit %d)", other.code)
	}
	assertNoLocalLeak(t, "unlisted consumer", other.stdout, other.stderr)
	argv := localRun(t, env, "", "exec", "--allow-argv", "--env", "K=my-ref", "--",
		helperBin, "{{keyref:my-ref}}")
	if argv.code != 10 {
		t.Fatalf("exec with an argv placeholder exit %d, want 10", argv.code)
	}
}

func TestLocalAllowedHostsChecksArgv(t *testing.T) {
	_, _, env := localHome(t)
	if r := localRun(t, env, "", "init"); r.code != 0 {
		t.Fatalf("init exit %d: %s", r.code, r.stderr)
	}
	if r := localRun(t, env, localSecret, "set", "my-ref", "--allow-host", "api.openai.com"); r.code != 0 {
		t.Fatalf("set exit %d: %s", r.code, r.stderr)
	}
	allowed := localRun(t, env, "", "exec", "--env", "K=my-ref", "--",
		helperBin, "https://api.openai.com/v1")
	if allowed.code != 0 {
		t.Fatalf("allowed host exit %d: %s", allowed.code, allowed.stderr)
	}
	for _, bad := range []string{
		"https://api.openai.com.evil.example/v1",
		"https://evil.example/v1",
		"https://" + "api.openai.com:443@evil.example/v1",
		"HTTPS://" + "api.openai.com:443@evil.example/v1",
		"https:///api.openai.com",
	} {
		marker := filepath.Join(t.TempDir(), "started")
		r := localRun(t, env, "", "exec", "--env", "K=my-ref", "--", helperBin, "sleep", "0s", marker, bad)
		if r.code != 10 || !strings.Contains(r.stderr, "allowedHosts") {
			t.Fatalf("URL policy check: exit %d, %q", r.code, r.stderr)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatal("host policy rejection started the child")
		}
		assertNoLocalLeak(t, "local allowedHosts", r.stdout, r.stderr)
	}
}

// The headless path: KEYREF_LOCAL_MASTER replaces the keyring entirely,
// and keyref copies no key material into it.
func TestLocalSourceWithAnEnvironmentKey(t *testing.T) {
	home, keyringDir, env := localHome(t)
	master := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))
	env = localEnv(home, keyringDir, "KEYREF_LOCAL_MASTER="+master)

	if run := localRun(t, env, "", "init"); run.code != 0 {
		t.Fatalf("init exit %d: %s", run.code, run.stderr)
	}
	if run := localRun(t, env, localSecret, "set", "my-ref"); run.code != 0 {
		t.Fatalf("set exit %d: %s", run.code, run.stderr)
	}
	reveal := localRevealRun(t, env, "get", "my-ref", "--reveal")
	if reveal.code != 0 || reveal.stdout != localSecret {
		t.Fatalf("get --reveal = %q (exit %d): %s", reveal.stdout, reveal.code, reveal.stderr)
	}
	entries, err := os.ReadDir(keyringDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("an environment-provided key was copied into the keyring: %v", entries)
	}
}

// Several local vaults can coexist; --vault, KEYREF_VAULT and the
// configured default each pick one.
func TestLocalSourceSelection(t *testing.T) {
	_, _, env := localHome(t)
	workDir := t.TempDir()
	// A local vault's parent directory must be private.
	if err := os.Chmod(workDir, 0o700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(workDir, "work.db")

	add := localRun(t, env, "", "source", "add", "work", "--path", other)
	if add.code != 0 {
		t.Fatalf("source add exit %d: %s", add.code, add.stderr)
	}
	if run := localRun(t, env, "", "init", "--vault", "work"); run.code != 0 {
		t.Fatalf("init --vault work exit %d: %s", run.code, run.stderr)
	}
	if run := localRun(t, env, localSecret, "set", "my-ref", "--vault", "work"); run.code != 0 {
		t.Fatalf("set --vault work exit %d: %s", run.code, run.stderr)
	}

	// The default source is still the built-in local vault, which has
	// no vault file yet in this data directory.
	missing := localRun(t, env, "", "get", "my-ref")
	if missing.code != 1 {
		t.Fatalf("get on the uninitialized default source exit %d, want 1", missing.code)
	}
	if !strings.Contains(missing.stderr, "keyref init") {
		t.Fatalf("get did not say how to fix it: %q", missing.stderr)
	}
	// --vault finds it.
	byFlag := localRevealRun(t, env, "get", "my-ref", "--vault", "work", "--reveal")
	if byFlag.code != 0 || byFlag.stdout != localSecret {
		t.Fatalf("get --vault work = %q (exit %d): %s", byFlag.stdout, byFlag.code, byFlag.stderr)
	}
	metadata := localRun(t, env, "", "get", "my-ref", "--vault", "work", "--format", "json")
	var entry map[string]any
	if err := json.Unmarshal([]byte(metadata.stdout), &entry); metadata.code != 0 || err != nil || entry["vault"] != "work" || entry["type"] != "secret" {
		t.Fatalf("custom vault metadata: exit %d, output %s, error %v", metadata.code, metadata.stdout, err)
	}
	if retired := localRun(t, env, "", "get", "my-ref", "--source", "work"); retired.code != 2 {
		t.Fatalf("get with retired --source flag exited %d, want 2", retired.code)
	}
	// KEYREF_VAULT finds it too.
	byEnv := localRevealRun(t, append(env, "KEYREF_VAULT=work"), "get", "my-ref", "--reveal")
	if byEnv.code != 0 || byEnv.stdout != localSecret {
		t.Fatalf("get with KEYREF_VAULT = %q (exit %d): %s", byEnv.stdout, byEnv.code, byEnv.stderr)
	}
	// And so does the configured default.
	if run := localRun(t, env, "", "source", "default", "work"); run.code != 0 {
		t.Fatalf("source default exit %d: %s", run.code, run.stderr)
	}
	byDefault := localRevealRun(t, env, "get", "my-ref", "--reveal")
	if byDefault.code != 0 || byDefault.stdout != localSecret {
		t.Fatalf("get on the new default = %q (exit %d): %s", byDefault.stdout, byDefault.code, byDefault.stderr)
	}
	// Removing the source drops it from the configuration; the vault
	// file itself stays.
	if run := localRun(t, env, "", "source", "remove", "work"); run.code != 0 {
		t.Fatalf("source remove exit %d: %s", run.code, run.stderr)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("removing a source deleted its vault file: %v", err)
	}
}

// TestInterruptTerminatesTheChild pins the 2026-11 fix and issue #8: the
// child runs in its own process group, so the terminal's SIGINT reaches
// only keyref. Keyref must forward the signal itself — not SIGKILL — so
// the child can run its cleanup, then exit with a handled 130 rather
// than leave an orphan that holds the injected secret.
func TestInterruptTerminatesTheChild(t *testing.T) {
	_, _, env := localHome(t)
	if r := localRun(t, env, "", "init"); r.code != 0 {
		t.Fatalf("init exit %d: %s", r.code, r.stderr)
	}
	if r := localRun(t, env, localSecret, "set", "my-ref"); r.code != 0 {
		t.Fatalf("set exit %d: %s", r.code, r.stderr)
	}

	// The long-running child is the e2e helper's sleep mode, keyed by the
	// run's unique helper path so the process scan cannot match anything
	// else on the machine. Its marker file records which signal arrived.
	markerFile := filepath.Join(t.TempDir(), "signal.txt")
	marker := helperBin + " sleep"
	cmd := exec.Command(cliBin, "exec", "--env", "KEY=my-ref", "--", helperBin, "sleep", "30s", markerFile)
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()

	// Wait for the child's handler to be installed: it writes "ready"
	// after signal.Notify, so the interrupt cannot race the setup.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if raw, err := os.ReadFile(markerFile); err == nil && string(raw) == "ready" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the child never installed its signal handler; output: %s", out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}

	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case werr := <-done:
		ee, ok := werr.(*exec.ExitError)
		if !ok || ee.ExitCode() != 130 {
			t.Fatalf("keyref exit = %v, want a handled exit 130", werr)
		}
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			t.Fatal("keyref died from the signal instead of handling it")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("keyref did not exit after SIGINT")
	}

	// The child must be gone too: no orphan holding the injected secret.
	deadline = time.Now().Add(3 * time.Second)
	for processRunning(t, marker) {
		if time.Now().After(deadline) {
			t.Fatal("the child outlived keyref")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// And it must have received SIGINT, not SIGKILL: its handler ran.
	got, err := os.ReadFile(markerFile)
	if err != nil {
		t.Fatalf("the child ran no signal handler: %v", err)
	}
	if !strings.Contains(string(got), "interrupt") {
		t.Fatalf("the child received %q, want SIGINT", got)
	}
	assertNoLocalLeak(t, "interrupted exec", out.String())
}

// TestInterruptEscalatesToSIGKILL covers the rest of issue #8: a child
// that ignores SIGINT gets SIGKILL after the grace period, and keyref
// still exits with the handled 128+signal after the grace rather than
// immediately.
func TestInterruptEscalatesToSIGKILL(t *testing.T) {
	_, _, env := localHome(t)
	if r := localRun(t, env, "", "init"); r.code != 0 {
		t.Fatalf("init exit %d: %s", r.code, r.stderr)
	}
	if r := localRun(t, env, localSecret, "set", "my-ref"); r.code != 0 {
		t.Fatalf("set exit %d: %s", r.code, r.stderr)
	}

	marker := helperBin + " sleep"
	markerFile := filepath.Join(t.TempDir(), "ignoring")
	cmd := exec.Command(cliBin, "exec", "--env", "KEY=my-ref", "--", helperBin, "sleep", "30s", "ignore", markerFile)
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()

	// Wait for the child itself to prove it is ignoring SIGINT. pgrep
	// would match keyref's own argv here — the child's path and "sleep"
	// are both in keyref's command line — and an interrupt sent before
	// keyref reaches its signal handler kills keyref on Linux.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(markerFile); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the child never started; output: %s", out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}

	sent := time.Now()
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case werr := <-done:
		ee, ok := werr.(*exec.ExitError)
		if !ok || ee.ExitCode() != 130 {
			t.Fatalf("keyref exit = %v, want a handled exit 130", werr)
		}
		// The old handler sent SIGKILL at once; the grace period is the
		// difference between "forwarded" and "escalated".
		if elapsed := time.Since(sent); elapsed < 1500*time.Millisecond {
			t.Fatalf("keyref killed the child after %v, before the grace period", elapsed)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("keyref did not exit after SIGINT")
	}
	deadline = time.Now().Add(3 * time.Second)
	for processRunning(t, marker) {
		if time.Now().After(deadline) {
			t.Fatal("the child outlived keyref")
		}
		time.Sleep(20 * time.Millisecond)
	}
	assertNoLocalLeak(t, "escalated exec", out.String())
}

// processRunning reports whether a process whose command line contains
// name exists (pgrep matches the full argv).
func processRunning(t *testing.T, name string) bool {
	t.Helper()
	return exec.Command("pgrep", "-f", name).Run() == nil
}

// TestLockCoversLocalSources pins the 2026-11 fix: `keyref lock` used to
// be a sync-only flag the local source ignored. While locked no unwrap
// path runs, and unlock (exit 0) restores normal operation.
func TestLockCoversLocalSources(t *testing.T) {
	_, _, env := localHome(t)
	if r := localRun(t, env, "", "init"); r.code != 0 {
		t.Fatalf("init exit %d: %s", r.code, r.stderr)
	}
	if r := localRun(t, env, localSecret, "set", "my-ref"); r.code != 0 {
		t.Fatalf("set exit %d: %s", r.code, r.stderr)
	}
	if r := localRun(t, env, "", "get", "my-ref"); r.code != 0 {
		t.Fatalf("get exit %d: %s", r.code, r.stderr)
	}

	if r := localRun(t, env, "", "lock"); r.code != 0 {
		t.Fatalf("lock exit %d: %s", r.code, r.stderr)
	}
	get := localRun(t, env, "", "get", "my-ref")
	if get.code != 12 {
		t.Fatalf("locked get exit %d, want 12: %s", get.code, get.stderr)
	}
	if strings.Contains(get.stdout+get.stderr, localSecret) {
		t.Fatal("locked get leaked the secret")
	}
	ex := localRun(t, env, "", "exec", "--env", "KEY=my-ref", "--", helperBin, "print-env")
	if ex.code != 12 {
		t.Fatalf("locked exec exit %d, want 12: %s", ex.code, ex.stderr)
	}

	if r := localRun(t, env, "", "unlock"); r.code != 0 {
		t.Fatalf("unlock exit %d: %s", r.code, r.stderr)
	}
	if r := localRun(t, env, "", "get", "my-ref"); r.code != 0 {
		t.Fatalf("get after unlock exit %d: %s", r.code, r.stderr)
	}
}

// TestInitNeverOverwritesAnotherVaultsKey pins issue #2: the keyring
// entry is bound to the vault's store id, so a second vault in another
// data directory cannot replace the first vault's master key.
func TestInitNeverOverwritesAnotherVaultsKey(t *testing.T) {
	root := t.TempDir()
	keyringDir := filepath.Join(root, "keyring")
	home1 := filepath.Join(root, "home1")
	home2 := filepath.Join(root, "home2")
	env1 := localEnv(home1, keyringDir)
	env2 := localEnv(home2, keyringDir)

	if r := localRun(t, env1, "", "init"); r.code != 0 {
		t.Fatalf("first init exit %d: %s", r.code, r.stderr)
	}
	if r := localRun(t, env1, localSecret, "set", "my-ref"); r.code != 0 {
		t.Fatalf("first set exit %d: %s", r.code, r.stderr)
	}

	// A second data directory resolves to the same source name, "local".
	if r := localRun(t, env2, "", "init"); r.code != 0 {
		t.Fatalf("second init exit %d: %s", r.code, r.stderr)
	}
	if r := localRun(t, env2, "another-secret-value", "set", "other-ref"); r.code != 0 {
		t.Fatalf("second set exit %d: %s", r.code, r.stderr)
	}

	// The first vault still opens with its own key: nothing overwrote it.
	reveal := localRevealRun(t, env1, "get", "my-ref", "--reveal")
	if reveal.code != 0 || reveal.stdout != localSecret {
		t.Fatalf("the first vault lost its key after a second init: %q (exit %d): %s",
			reveal.stdout, reveal.code, reveal.stderr)
	}

	// One keyring entry per vault, bound to each vault's store id.
	entries, err := os.ReadDir(keyringDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected one keyring entry per vault, got %d", len(entries))
	}
}

// TestConcurrentSourceAddsDoNotLoseUpdates pins issue #6: sources.json
// is replaced atomically under an advisory lock, so parallel load-
// modify-save writers keep every update and readers never see a
// truncated file.
func TestConcurrentSourceAddsDoNotLoseUpdates(t *testing.T) {
	_, _, env := localHome(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	const n = 8
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failures []string
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("src%d", i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(cliBin, "source", "add", name,
				"--path", filepath.Join(dir, name+".db"))
			cmd.Env = env
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Run(); err != nil {
				mu.Lock()
				failures = append(failures, name+": "+err.Error()+" "+out.String())
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(failures) > 0 {
		t.Fatalf("concurrent source add failed: %v", failures)
	}

	list := localRun(t, env, "", "source", "list")
	if list.code != 0 {
		t.Fatalf("source list exit %d: %s", list.code, list.stderr)
	}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("src%d", i)
		if !strings.Contains(list.stdout, name) {
			t.Fatalf("source %s was lost:\n%s", name, list.stdout)
		}
	}
}
