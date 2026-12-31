package main

import (
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidessen/keyref/cli/internal/cache"
	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/device"
	"github.com/lidessen/keyref/cli/internal/pair"
	"github.com/lidessen/keyref/cli/internal/session"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/exitcode"
)

func invokeDispatch(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = outW, errW
	code := -1
	func() {
		defer func() {
			if r := recover(); r != nil {
				if fe, ok := r.(fatalExit); ok {
					code = fe.code
					return
				}
				panic(r)
			}
		}()
		code = dispatch(args[0], args[1:])
	}()
	outW.Close()
	errW.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	out, _ := io.ReadAll(outR)
	outR.Close()
	errOut, _ := io.ReadAll(errR)
	errR.Close()
	return code, string(out), string(errOut)
}

func isolatedEnv(t *testing.T) (home, keyring string) {
	t.Helper()
	base := t.TempDir()
	home = filepath.Join(base, "home")
	keyring = filepath.Join(base, "keyring")
	t.Setenv("KEYREF_HOME", home)
	t.Setenv("KEYREF_KEYRING_DIR", keyring)
	t.Setenv("KEYREF_SOURCE", "")
	t.Setenv("KEYREF_VAULT", "")
	t.Setenv("KEYREF_SERVER", "")
	return home, keyring
}

func TestRootMissingAndUnknownCommandAreConcise(t *testing.T) {
	home, keyring := isolatedEnv(t)
	out, stderr := sshTestInvoke(t, nil, 2)
	if out != "" || stderr != "keyref: missing command\nRun \"keyref --help\" for usage.\n" {
		t.Fatalf("missing command output = (%q, %q)", out, stderr)
	}
	out, stderr = sshTestInvoke(t, nil, 2, "bogus")
	if out != "" || stderr != "keyref: unknown command \"bogus\"\nRun \"keyref --help\" for usage.\n" {
		t.Fatalf("unknown command output = (%q, %q)", out, stderr)
	}
	for _, p := range []string{home, keyring} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("root error touched %s: %v", p, err)
		}
	}
}

func TestUsageErrorsAreConciseAndSideEffectFree(t *testing.T) {
	cases := []struct {
		name string
		args []string
		cmd  string
	}{
		{"get unknown flag", []string{"get", "--bogus"}, "get"},
		{"get missing ref", []string{"get"}, "get"},
		{"get extra arg", []string{"get", "one", "two"}, "get"},
		{"set missing ref", []string{"set"}, "set"},
		{"set unknown flag", []string{"set", "--bogus"}, "set"},
		{"generate missing ref", []string{"generate"}, "generate"},
		{"generate unknown flag", []string{"generate", "--bogus"}, "generate"},
		{"list unknown flag", []string{"list", "--bogus"}, "list"},
		{"list extra arg", []string{"list", "extra"}, "list"},
		{"status unknown flag", []string{"status", "--bogus"}, "status"},
		{"lock extra arg", []string{"lock", "extra"}, "lock"},
		{"unlock extra arg", []string{"unlock", "extra"}, "unlock"},
		{"rename missing args", []string{"rename", "only-old"}, "rename"},
		{"delete missing ref", []string{"delete"}, "delete"},
		{"doctor extra arg", []string{"doctor", "extra"}, "doctor"},
		{"mcp extra arg", []string{"mcp", "extra"}, "mcp"},
		{"update extra arg", []string{"update", "extra"}, "update"},
		{"push unknown flag", []string{"push", "--bogus"}, "push"},
		{"pull extra selection", []string{"pull", "--all", "one"}, "pull"},
		{"import-env unknown flag", []string{"import-env", "--bogus"}, "import-env"},
		{"import-env missing file", []string{"import-env", "--map", "TOKEN=token"}, "import-env"},
		{"import-env extra arg", []string{"import-env", "--file", "/tmp/x", "--map", "TOKEN=token", "extra"}, "import-env"},
		{"init extra arg", []string{"init", "extra"}, "init"},
		{"init unknown flag", []string{"init", "--bogus"}, "init"},
		{"pair extra arg", []string{"pair", "extra"}, "pair"},
		{"pair invalid kind", []string{"pair", "--kind", "bad"}, "pair"},
		{"session extra arg", []string{"session", "extra"}, "session"},
		{"sync extra arg", []string{"sync", "extra"}, "sync"},
		{"version extra arg", []string{"version", "extra"}, "version"},
		{"version unknown flag", []string{"version", "--bogus"}, "version"},
		{"decider missing command", []string{"decider"}, "decider"},
		{"decider unknown command", []string{"decider", "bogus"}, "decider"},
		{"decider unknown flag", []string{"decider", "--bogus"}, "decider"},
		{"decider run extra arg", []string{"decider", "run", "--review-api", "https://example.test", "extra"}, "decider run"},
		{"decider run unknown flag", []string{"decider", "run", "--bogus"}, "decider run"},
		{"decider run missing review api", []string{"decider", "run"}, "decider run"},
		{"vault missing command", []string{"vault"}, "vault"},
		{"vault unknown command", []string{"vault", "bogus"}, "vault"},
		{"vault unknown flag", []string{"vault", "--bogus"}, "vault"},
		{"vault list extra arg", []string{"vault", "list", "extra"}, "vault list"},
		{"vault default extra arg", []string{"vault", "default", "one", "two"}, "vault default"},
		{"vault add missing name", []string{"vault", "add"}, "vault add"},
		{"vault add unknown flag", []string{"vault", "add", "--bogus"}, "vault add"},
		{"vault remove missing name", []string{"vault", "remove"}, "vault remove"},
		{"remote missing command", []string{"remote"}, "remote"},
		{"remote unknown command", []string{"remote", "bogus"}, "remote"},
		{"remote unknown flag", []string{"remote", "--bogus"}, "remote"},
		{"remote login unknown flag", []string{"remote", "login", "--bogus"}, "remote login"},
		{"remote login extra arg", []string{"remote", "login", "https://a.test", "https://b.test"}, "remote login"},
		{"remote login invalid origin", []string{"remote", "login", "http://insecure.example"}, "remote login"},
		{"remote logout extra arg", []string{"remote", "logout", "extra"}, "remote logout"},
		{"list all with vault", []string{"list", "--all", "--vault", "local"}, "list"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, keyring := isolatedEnv(t)
			code, out, stderr := invokeDispatch(t, tc.args...)
			if code != 2 {
				t.Fatalf("exit %d, want 2; stdout %q stderr %q", code, out, stderr)
			}
			if out != "" {
				t.Fatalf("usage error wrote stdout: %q", out)
			}
			lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
			if len(lines) != 2 {
				t.Fatalf("usage error must be exactly two lines, got %q", stderr)
			}
			if !strings.HasPrefix(lines[0], "keyref "+tc.cmd+": ") {
				t.Fatalf("first line = %q, want prefix %q", lines[0], "keyref "+tc.cmd+": ")
			}
			wantHint := "Run \"keyref " + tc.cmd + " --help\" for usage."
			if lines[1] != wantHint {
				t.Fatalf("second line = %q, want %q", lines[1], wantHint)
			}
			for _, banned := range []string{"usage: keyref", "credential types:", "examples:"} {
				if strings.Contains(stderr, banned) {
					t.Fatalf("usage error dumped help (%q): %q", banned, stderr)
				}
			}
			for _, p := range []string{home, keyring} {
				if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("validation failure touched %s: %v", p, err)
				}
			}
		})
	}
}

func TestMultiLevelHelpSharesCommandDefinitions(t *testing.T) {
	routes := [][]string{
		{"version"}, {"server"}, {"server", "set"}, {"pair"}, {"session"}, {"sync"}, {"init"},
		{"set"}, {"generate"}, {"import-env"}, {"rename"}, {"delete"}, {"list"}, {"get"},
		{"status"}, {"lock"}, {"unlock"}, {"ssh"}, {"exec"}, {"doctor"},
		{"mcp"}, {"update"}, {"push"}, {"pull"}, {"decider"}, {"decider", "run"},
		{"vault"}, {"vault", "list"}, {"vault", "default"}, {"vault", "add"}, {"vault", "remove"},
		{"remote"}, {"remote", "login"}, {"remote", "logout"},
	}
	for _, route := range routes {
		name := strings.Join(route, " ")
		t.Run(name, func(t *testing.T) {
			home, keyring := isolatedEnv(t)
			code, out, stderr := invokeDispatch(t, append([]string{"help"}, route...)...)
			if code != 0 || stderr != "" || !strings.Contains(out, "usage: keyref ") || !strings.Contains(out, "examples:") {
				t.Fatalf("help %s: exit %d stdout %q stderr %q", name, code, out, stderr)
			}
			direct := append(append([]string{}, route[1:]...), "--help")
			dcode, dout, dstderr := invokeDispatch(t, append([]string{route[0]}, direct...)...)
			if dcode != 0 || dstderr != "" || dout != out {
				t.Fatalf("help %s differs from --help: exit %d stderr %q", name, dcode, dstderr)
			}
			for _, p := range []string{home, keyring} {
				if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("help %s touched %s: %v", name, p, err)
				}
			}
		})
	}
}

func TestHelpRootAndUnknownPaths(t *testing.T) {
	home, keyring := isolatedEnv(t)
	code, out, stderr := invokeDispatch(t, "help")
	if code != 0 || stderr != "" || !strings.Contains(out, "usage: keyref <command>") {
		t.Fatalf("help: exit %d stdout %q stderr %q", code, out, stderr)
	}
	code, dout, dstderr := invokeDispatch(t, "--help")
	if code != 0 || dstderr != "" || dout != out {
		t.Fatalf("help differs from --help: exit %d stderr %q", code, dstderr)
	}
	for _, args := range [][]string{
		{"help", "bogus"},
		{"help", "__ssh-askpass"},
		{"help", "get", "extra"},
		{"help", "vault", "bogus"},
		{"help", "remote", "get"},
	} {
		code, out, stderr := invokeDispatch(t, args...)
		if code != 2 || out != "" {
			t.Fatalf("%v: exit %d stdout %q stderr %q", args, code, out, stderr)
		}
		lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
		if len(lines) != 2 || !strings.HasPrefix(lines[0], "keyref help: ") ||
			lines[1] != "Run \"keyref help --help\" for usage." {
			t.Fatalf("%v: unexpected error %q", args, stderr)
		}
	}
	for _, p := range []string{home, keyring} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("help touched %s: %v", p, err)
		}
	}
}

func TestParseArgsAndHelpStopAtDashDash(t *testing.T) {
	fs := flag.NewFlagSet("sample", flag.ContinueOnError)
	value := fs.String("flag", "", "sample flag")
	fs.SetOutput(io.Discard)
	rest, err := parseArgs(fs, []string{"first", "--flag", "value", "--", "--help", "-x", "tail"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"first", "--help", "-x", "tail"}
	if strings.Join(rest, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("parseArgs = %q, want %q", rest, want)
	}
	if *value != "value" {
		t.Fatalf("--flag = %q, want value", *value)
	}
	fs2 := flag.NewFlagSet("sample", flag.ContinueOnError)
	prepareHelp(fs2, []string{"--", "--help"})
	if fs2.Output() == os.Stdout {
		t.Fatal("--help after -- was treated as keyref help")
	}
	help, _, after := scanArgs(fs2, []string{"--", "--help"})
	if help || len(after) != 1 || after[0] != "--help" {
		t.Fatalf("scanArgs after -- = (%v, %q)", help, after)
	}
}

func TestDashDashPassthroughForExecAndSSH(t *testing.T) {
	sshTestVault(t)
	// The child receives every token after "--" verbatim, including a
	// literal "--" and option-looking flags.
	out, stderr := sshTestInvoke(t, nil, 0, "exec", "--", "/bin/echo", "--", "--help", "--unknown", "-h")
	if out != "-- --help --unknown -h\n" {
		t.Fatalf("exec child argv = %q, stderr %q", out, stderr)
	}

	sshTestInstallClient(t)
	sshTestInvoke(t, sshTestKey(t, false), 0, "set", "ssh-key", "--type", "ssh", "--auth", "key", "--host", "example.com")
	out, stderr = sshTestInvoke(t, nil, 0, "ssh", "ssh-key", "--", "--help", "--unknown", "-h")
	wantSSH := "--\nexample.com\n--help\n--unknown\n-h\n"
	if out != wantSSH {
		t.Fatalf("ssh args = %q, want %q (stderr %q)", out, wantSSH, stderr)
	}
}

func TestRunExecCoreUsesResolvedPathsForLock(t *testing.T) {
	mcpTestEnv(t)
	if _, err := device.LoadOrCreate(secretStore()); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	st, err := cache.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetKV(session.KVVaultID, []byte("vault-test")); err != nil {
		t.Fatal(err)
	}
	if err := st.SetKV(pair.KVOwnerSignPub, []byte("owner-test")); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	lockFile := filepath.Join(dir, "locked")
	if err := os.WriteFile(lockFile, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := config.Paths{
		Dir:        dir,
		ServerFile: filepath.Join(dir, "server.conf"),
		CacheFile:  filepath.Join(dir, "cache.sqlite"),
		LockFile:   lockFile,
	}
	spec := source.Spec{Name: source.SyncName, Kind: source.KindSync}
	var stderr strings.Builder
	code := runExecCore(execOptions{
		DryRun: true,
		Paths:  &p,
		Spec:   &spec,
		Argv:   []string{"/bin/true"},
		Stdout: io.Discard,
		Stderr: &stderr,
	})
	if code != exitcode.SessionLocked || !strings.Contains(stderr.String(), "session is locked") {
		t.Fatalf("locked exec core: exit %d stderr %q", code, stderr.String())
	}
}

func TestUsageErrorsIncludeNoRawFlagOutput(t *testing.T) {
	isolatedEnv(t)
	fs := flag.NewFlagSet("sample", flag.ContinueOnError)
	doc := commandHelp{summary: "sample command", examples: []string{"keyref sample"}}
	if handleHelp(fs, doc, []string{"--bogus"}) {
		t.Fatal("--bogus was treated as help")
	}
	if err := fs.Parse([]string{"--bogus"}); err == nil {
		t.Fatal("unknown flag parsed without error")
	}
	if got := fs.Output(); got != io.Discard {
		t.Fatalf("parse output = %v, want io.Discard", got)
	}

	oldErr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	code := parseError("sample", errors.New("flag provided but not defined: -bogus"))
	w.Close()
	os.Stderr = oldErr
	raw, _ := io.ReadAll(r)
	r.Close()
	if code != 2 || string(raw) != "keyref sample: unknown flag: --bogus\nRun \"keyref sample --help\" for usage.\n" {
		t.Fatalf("parseError = %d %q", code, raw)
	}
}

func TestImportEnvUsageErrorIsSecretSafe(t *testing.T) {
	isolatedEnv(t)
	const value = "synthetic-value-must-not-appear"
	for _, args := range [][]string{
		{"import-env", "--unexpected=" + value},
		{"import-env", "--map", "TOKEN=token"},
		{"import-env", "--file", "/tmp/input.env", "--map", "TOKEN=token", value},
	} {
		code, out, stderr := invokeDispatch(t, args...)
		want := "keyref import-env: INVALID_ARGUMENTS\nRun \"keyref import-env --help\" for usage.\n"
		if code != 2 || out != "" || stderr != want {
			t.Fatalf("%v: exit %d stdout %q stderr %q", args, code, out, stderr)
		}
		if strings.Contains(stderr, value) {
			t.Fatalf("%v echoed caller input in stderr: %q", args, stderr)
		}
	}
}

func TestStaticFlagValidationIsSideEffectFree(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		cmd    string
		reason string
	}{
		{"vault add relative path", []string{"vault", "add", "team", "--path", "relative.db"}, "vault add", "needs an absolute vault path"},
		{"vault add invalid name", []string{"vault", "add", "BadName"}, "vault add", "a source name"},
		{"vault add builtin", []string{"vault", "add", "local"}, "vault add", "built-in"},
		{"set invalid type", []string{"set", "prod", "--type", "bogus"}, "set", "--type must be secret, login, or ssh"},
		{"set invalid auth", []string{"set", "prod", "--type", "ssh", "--auth", "bogus"}, "set", "--auth must be password or key"},
		{"set key file conflict", []string{"set", "prod", "--type", "ssh", "--auth", "password", "--key-file", "key"}, "set", "--key-file requires --auth key"},
		{"set invalid port", []string{"set", "prod", "--type", "ssh", "--port", "65536"}, "set", "--port must be between 0 and 65535"},
		{"set ssh url conflict", []string{"set", "prod", "--type", "ssh", "--url", "https://example.test"}, "set", "--url cannot be combined"},
		{"set secret login conflict", []string{"set", "prod", "--type", "secret", "--username", "person"}, "set", "--type secret cannot be combined"},
		{"generate invalid length", []string{"generate", "prod", "--length", "7"}, "generate", "between 8 and 128"},
		{"generate invalid charset", []string{"generate", "prod", "--charset", "hex"}, "generate", "charset must be"},
		{"generate ssh rejected", []string{"generate", "prod", "--type", "ssh"}, "generate", "not supported by generate"},
		{"generate overwrite rejected", []string{"generate", "prod", "--overwrite"}, "generate", "unknown flag: --overwrite"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home, keyring := isolatedEnv(t)
			code, out, stderr := invokeDispatch(t, tc.args...)
			if code != 2 || out != "" {
				t.Fatalf("exit %d stdout %q stderr %q", code, out, stderr)
			}
			lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
			wantHint := "Run \"keyref " + tc.cmd + " --help\" for usage."
			if len(lines) != 2 || !strings.HasPrefix(lines[0], "keyref "+tc.cmd+": ") ||
				!strings.Contains(lines[0], tc.reason) || lines[1] != wantHint {
				t.Fatalf("unexpected stderr %q", stderr)
			}
			for _, p := range []string{home, keyring} {
				if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("static validation touched %s: %v", p, err)
				}
			}
		})
	}

	t.Run("set ssh missing auth nonterminal", func(t *testing.T) {
		home, keyring := isolatedEnv(t)
		out, stderr := sshTestInvoke(t, nil, 2, "set", "prod", "--type", "ssh")
		if out != "" || !strings.Contains(stderr, "keyref set: --type ssh requires --auth") ||
			!strings.Contains(stderr, "Run \"keyref set --help\" for usage.") {
			t.Fatalf("unexpected output (%q, %q)", out, stderr)
		}
		for _, p := range []string{home, keyring} {
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("static validation touched %s: %v", p, err)
			}
		}
	})
}

func TestRemovedCommandRoutes(t *testing.T) {
	for _, args := range [][]string{
		{"source"},
		{"source", "list"},
		{"source", "list", "--json"},
		{"source", "default"},
		{"source", "add", "team"},
		{"source", "remove", "team"},
		{"remote", "status"},
		{"remote", "list"},
		{"remote", "get", "ref"},
		{"remote", "set", "ref"},
		{"remote", "delete", "ref"},
		{"remote", "exec", "--env", "K=ref", "--", "true"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			home, keyring := isolatedEnv(t)
			code, out, stderr := invokeDispatch(t, args...)
			if code != 2 || out != "" || !strings.Contains(stderr, "unknown command") {
				t.Fatalf("exit %d stdout %q stderr %q", code, out, stderr)
			}
			for _, p := range []string{home, keyring} {
				if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("removed route touched %s: %v", p, err)
				}
			}
		})
	}
	for _, key := range []string{"source", "source list", "remote status", "remote get", "remote exec"} {
		code, out, stderr := invokeDispatch(t, append([]string{"help"}, strings.Fields(key)...)...)
		if code != 2 || out != "" || !strings.Contains(stderr, "unknown command") {
			t.Fatalf("help %s: exit %d stdout %q stderr %q", key, code, out, stderr)
		}
	}
}

func TestUsageGroupsPlaceServerUnderTools(t *testing.T) {
	out, stderr := sshTestInvoke(t, nil, 0, "help")
	if stderr != "" {
		t.Fatalf("help stderr = %q", stderr)
	}
	section := func(title string) string {
		t.Helper()
		start := strings.Index(out, title)
		if start < 0 {
			t.Fatalf("help missing section %q:\n%s", title, out)
		}
		rest := out[start+len(title):]
		if end := strings.Index(rest, "\n\n"); end >= 0 {
			return rest[:end]
		}
		return rest
	}
	tools := section("vaults & tools:")
	for _, want := range []string{"server", "vault", "remote", "push", "pull"} {
		if !strings.Contains(tools, want) {
			t.Fatalf("vaults & tools missing %q: %q", want, tools)
		}
	}
	if strings.Contains(tools, "source") {
		t.Fatalf("vaults & tools still lists source: %q", tools)
	}
	paired := section("paired vault (iOS):")
	for _, want := range []string{"pair", "session", "sync", "decider"} {
		if !strings.Contains(paired, want) {
			t.Fatalf("paired vault group missing %q: %q", want, paired)
		}
	}
	if strings.Contains(paired, "server") {
		t.Fatalf("paired vault group still lists server: %q", paired)
	}
}
