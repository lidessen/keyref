package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/localvault"
)

func setLocalEnv(t *testing.T, home, keyring, master string) {
	t.Helper()
	t.Setenv("KEYREF_HOME", home)
	t.Setenv("KEYREF_KEYRING_DIR", keyring)
	t.Setenv("KEYREF_VAULT", "")
	t.Setenv("KEYREF_SERVER", "")
	t.Setenv("KEYREF_SOURCE", "")
	t.Setenv("KEYREF_LOCAL_MASTER", master)
}

func newLocalVaultAt(t *testing.T, home string, key []byte) {
	t.Helper()
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := local.Create(filepath.Join(home, "local.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestLocalLockPrecedesKeyringDirectory pins the review fix: while locked,
// read-only and writable commands return SessionLocked (12) before the
// keyring directory is opened, created, or chmodded, even when
// KEYREF_KEYRING_DIR is unusable or missing.
func TestLocalLockPrecedesKeyringDirectory(t *testing.T) {
	base := t.TempDir()
	key := bytes.Repeat([]byte{7}, 32)
	parentFile := filepath.Join(base, "ring-parent")
	if err := os.WriteFile(parentFile, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	unusableRing := filepath.Join(parentFile, "ring")
	missingRing := filepath.Join(base, "missing-ring")
	master := base64.StdEncoding.EncodeToString(key)

	for _, tc := range []struct {
		name string
		ring string
	}{
		{"unusable keyring dir", unusableRing},
		{"missing keyring dir", missingRing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.Join(base, "home-"+strings.ReplaceAll(tc.name, " ", "-"))
			newLocalVaultAt(t, home, key)
			if err := os.WriteFile(filepath.Join(home, localvault.LockFileName), []byte("1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			setLocalEnv(t, home, tc.ring, master)

			for _, args := range [][]string{{"get", "tok"}, {"delete", "tok"}} {
				code, out, stderr := invokeDispatch(t, args...)
				if code != exitcode.SessionLocked {
					t.Fatalf("%v exit %d, want %d (stderr %q)", args, code, exitcode.SessionLocked, stderr)
				}
				if out != "" || !strings.Contains(stderr, "session is locked") {
					t.Fatalf("%v output out=%q stderr=%q", args, out, stderr)
				}
				if _, err := os.Lstat(tc.ring); err == nil {
					t.Fatalf("%v created keyring dir %s", args, tc.ring)
				}
			}
		})
	}
	if data, err := os.ReadFile(parentFile); err != nil || string(data) != "unchanged" {
		t.Fatalf("locked command modified keyring parent: %q %v", data, err)
	}
}

func TestCLILockRecognizesDanglingSymlink(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	key := bytes.Repeat([]byte{9}, 32)
	newLocalVaultAt(t, home, key)
	lock := filepath.Join(home, localvault.LockFileName)
	if err := os.Symlink(filepath.Join(home, "missing-lock-target"), lock); err != nil {
		t.Fatal(err)
	}
	if !locked(config.Paths{Dir: home, LockFile: lock}) {
		t.Fatal("dangling lock symlink was not detected")
	}
	missingRing := filepath.Join(base, "missing-ring")
	setLocalEnv(t, home, missingRing, base64.StdEncoding.EncodeToString(key))
	code, out, stderr := invokeDispatch(t, "get", "tok")
	if code != exitcode.SessionLocked || out != "" || !strings.Contains(stderr, "session is locked") {
		t.Fatalf("dangling symlink get exit %d out=%q stderr=%q", code, out, stderr)
	}
	if _, err := os.Lstat(missingRing); err == nil {
		t.Fatal("locked command created keyring dir")
	}
}

// TestInitWithEnvironmentKeySkipsUnusableKeyring pins that init with
// KEYREF_LOCAL_MASTER never opens the keyring, so an unusable or missing
// KEYREF_KEYRING_DIR cannot block or be created by initialization.
func TestInitWithEnvironmentKeySkipsUnusableKeyring(t *testing.T) {
	base := t.TempDir()
	key := bytes.Repeat([]byte{5}, 32)
	master := base64.StdEncoding.EncodeToString(key)
	parentFile := filepath.Join(base, "ring-parent")
	if err := os.WriteFile(parentFile, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	unusableRing := filepath.Join(parentFile, "ring")
	missingRing := filepath.Join(base, "missing-ring")

	for _, tc := range []struct {
		name string
		ring string
	}{
		{"unusable keyring dir", unusableRing},
		{"missing keyring dir", missingRing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.Join(base, "home-"+strings.ReplaceAll(tc.name, " ", "-"))
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(home, 0o700); err != nil {
				t.Fatal(err)
			}
			setLocalEnv(t, home, tc.ring, master)
			code, out, stderr := invokeDispatch(t, "init")
			if code != 0 || !strings.Contains(out, "Initialized local") || stderr != "" {
				t.Fatalf("init exit %d out=%q stderr=%q", code, out, stderr)
			}
			if _, err := os.Stat(filepath.Join(home, "local.db")); err != nil {
				t.Fatalf("init did not create the vault: %v", err)
			}
			if _, err := os.Lstat(tc.ring); err == nil {
				t.Fatalf("init with environment key touched keyring dir %s", tc.ring)
			}
		})
	}
	if data, err := os.ReadFile(parentFile); err != nil || string(data) != "unchanged" {
		t.Fatalf("init modified keyring parent: %q %v", data, err)
	}
}
