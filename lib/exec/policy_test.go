package exec

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	osexec "os/exec"
)

// denyListPolicy exercises the engine's default command check, which
// the GitHub account vault uses (design.md §7.3).
func denyListPolicy() Policy {
	return Policy{}
}

// truePath resolves a real, allowed binary for interpreter chains
// (macOS has /usr/bin/true, Linux /bin/true).
func truePath(t *testing.T) string {
	t.Helper()
	p, err := osexec.LookPath("true")
	if err != nil {
		t.Skip("no true binary on PATH")
	}
	return p
}

func writeScript(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDenyListRejectsShellsAndDumps(t *testing.T) {
	// Use the test binary's own directory structure: resolve real
	// system tools through PATH.
	for _, name := range []string{"sh", "cat", "env", "base64"} {
		_, err := CheckCommand([]string{name}, os.Getenv("PATH"), denyListPolicy())
		var pe *PolicyError
		if !errors.As(err, &pe) || !strings.Contains(pe.Reason, "built-in deny list") {
			t.Fatalf("%s: expected policy rejection, got %v", name, err)
		}
	}
	for _, name := range []string{"bash", "python", "node", "printenv", "xxd", "hexdump", "od", "openssl", "printf", "tee", "dd"} {
		if ItemAllowsCommand(name, denyListPolicy()) {
			t.Errorf("%s passed the default deny list", name)
		}
	}
	if _, err := CheckCommand([]string{"echo", "hi"}, os.Getenv("PATH"), denyListPolicy()); err != nil {
		t.Fatalf("echo rejected: %v", err)
	}
}

func TestSkipCommandNameChecksStillResolvesExecutable(t *testing.T) {
	policy := Policy{CommandChecks: SkipCommandNameChecks}
	if _, err := CheckCommand([]string{"sh"}, os.Getenv("PATH"), policy); err != nil {
		t.Fatalf("command name prevented use of a paired credential: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := CheckCommand([]string{missing}, "", policy); !isStartErr(err) {
		t.Fatalf("missing executable was not rejected: %v", err)
	}
}

func TestShebangFollowedAndDenied(t *testing.T) {
	dir := t.TempDir()
	shScript := writeScript(t, dir, "innocent", "#!/bin/sh\necho hi\n", 0o755)
	_, err := CheckCommand([]string{shScript}, "", denyListPolicy())
	if !isPolicyErr(err) {
		t.Fatalf("#!/bin/sh script accepted: %v", err)
	}

	// /usr/bin/env python3 indirection checks env AND python3
	// (design.md §7.3 step 2).
	if _, err := os.Stat("/usr/bin/env"); err == nil {
		if _, err := osexec.LookPath("python3"); err == nil {
			pyScript := writeScript(t, dir, "pyscript", "#!/usr/bin/env python3\nprint(1)\n", 0o755)
			_, err := CheckCommand([]string{pyScript}, os.Getenv("PATH"), denyListPolicy())
			if !isPolicyErr(err) {
				t.Fatalf("#!/usr/bin/env python3 script accepted: %v", err)
			}
		}
	}

	// A harmless custom interpreter chain is allowed: owninterp runs
	// under `true` (not in the deny list).
	ownInterp := writeScript(t, dir, "owninterp", "#!"+truePath(t)+"\n", 0o755)
	_ = ownInterp
	benign := writeScript(t, dir, "benign", "#!"+filepath.Join(dir, "owninterp")+"\n", 0o755)
	if _, err := CheckCommand([]string{benign}, "", denyListPolicy()); err != nil {
		t.Fatalf("benign script chain rejected: %v", err)
	}
}

func TestSetgidRejected(t *testing.T) {
	dir := t.TempDir()
	p := writeScript(t, dir, "setgidtool", "#!"+truePath(t)+"\n", 0o755)
	// The setgid bit only sticks when the file's group is one of ours
	// (macOS chgrp to the login group makes chmod 2755 effective).
	if err := os.Chown(p, -1, ownGroupID(t)); err != nil {
		t.Skipf("cannot chgrp test file: %v", err)
	}
	if err := os.Chmod(p, 0o2755); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode()&os.ModeSetgid == 0 {
		t.Skip("platform dropped the setgid bit; nothing to test")
	}
	_, err := CheckCommand([]string{p}, "", denyListPolicy())
	if !isStartErr(err) {
		t.Fatalf("setgid file accepted: %v", err)
	}
}

func ownGroupID(t *testing.T) int {
	t.Helper()
	fi, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Gid)
	}
	t.Skip("cannot determine group id")
	return 0
}

func TestUnresolvableFailsClosed(t *testing.T) {
	_, err := CheckCommand([]string{"definitely-not-a-real-binary-xyz"}, os.Getenv("PATH"), denyListPolicy())
	if !isStartErr(err) {
		t.Fatalf("unresolvable argv0 accepted: %v", err)
	}
	dir := t.TempDir()
	_, err = CheckCommand([]string{filepath.Join(dir, "missing")}, "", denyListPolicy())
	if !isStartErr(err) {
		t.Fatalf("missing path accepted: %v", err)
	}
	// Non-executable files are rejected too.
	p := writeScript(t, dir, "noexec", "#!"+truePath(t)+"\n", 0o644)
	_, err = CheckCommand([]string{p}, "", denyListPolicy())
	if !isStartErr(err) {
		t.Fatalf("non-executable accepted: %v", err)
	}
}

func TestSymlinkDisguiseResolved(t *testing.T) {
	dir := t.TempDir()
	target := writeScript(t, dir, "realtarget", "#!"+truePath(t)+"\n", 0o755)
	link := filepath.Join(dir, "mytool")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckCommand([]string{link}, "", denyListPolicy()); err != nil {
		t.Fatalf("symlinked benign tool rejected: %v", err)
	}
	// A symlink named innocently but pointing at a denied binary is
	// judged by the real path (design.md §7.3 step 3).
	shLink := filepath.Join(dir, "not-a-shell")
	if err := os.Symlink("/bin/sh", shLink); err != nil {
		t.Skip("/bin/sh not present")
	}
	_, err := CheckCommand([]string{shLink}, "", denyListPolicy())
	if !isPolicyErr(err) {
		t.Fatalf("disguised sh accepted: %v", err)
	}
}

func TestPATHSearchMatchesExecvp(t *testing.T) {
	dir := t.TempDir()
	writeScript(t, dir, "pathsearched", "#!"+truePath(t)+"\n", 0o755)
	if _, err := CheckCommand([]string{"pathsearched"}, dir, denyListPolicy()); err != nil {
		t.Fatalf("PATH search failed: %v", err)
	}
}

func TestAllowedHostsExactMatchOnly(t *testing.T) {
	argv := []string{"tool", "https://api.openai.com/v1"}
	if err := allowedHostsFromArgv(argv, []string{"api.openai.com"}); err != nil {
		t.Fatalf("exact host rejected: %v", err)
	}
	if err := allowedHostsFromArgv(argv, nil); err != nil {
		t.Fatalf("empty host list must mean no check: %v", err)
	}
	bad := []string{"tool", "https://api.openai.com.evil.example/x"}
	if err := allowedHostsFromArgv(bad, []string{"api.openai.com"}); err == nil {
		t.Fatal("suffix-spoofed host accepted")
	}
	other := []string{"tool", "https://evil.example/x"}
	if err := allowedHostsFromArgv(other, []string{"api.openai.com"}); err == nil {
		t.Fatal("foreign host accepted")
	}
	creds := []string{"tool", "https://user@api.openai.com/x"}
	if err := allowedHostsFromArgv(creds, []string{"api.openai.com"}); err != nil {
		t.Fatalf("host with credentials rejected: %v", err)
	}
}
