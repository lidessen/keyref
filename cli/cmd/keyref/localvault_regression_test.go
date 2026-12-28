package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/source"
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

func unsetEnv(t *testing.T, name string) {
	t.Helper()
	old, ok := os.LookupEnv(name)
	if ok {
		t.Cleanup(func() { _ = os.Setenv(name, old) })
	} else {
		t.Cleanup(func() { _ = os.Unsetenv(name) })
	}
	_ = os.Unsetenv(name)
}

func setLocalEnvWithoutMaster(t *testing.T, home, keyring string) {
	t.Helper()
	t.Setenv("KEYREF_HOME", home)
	t.Setenv("KEYREF_KEYRING_DIR", keyring)
	t.Setenv("KEYREF_VAULT", "")
	t.Setenv("KEYREF_SERVER", "")
	t.Setenv("KEYREF_SOURCE", "")
	unsetEnv(t, "KEYREF_LOCAL_MASTER")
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

// TestInitLockedExitsSessionLocked pins that init enforces <home>/locked
// before creating a vault or touching the keyring, even when
// KEYREF_LOCAL_MASTER is set.
func TestInitLockedExitsSessionLocked(t *testing.T) {
	base := t.TempDir()
	key := bytes.Repeat([]byte{8}, 32)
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
			if err := os.WriteFile(filepath.Join(home, localvault.LockFileName), []byte("1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			setLocalEnv(t, home, tc.ring, master)
			code, out, stderr := invokeDispatch(t, "init")
			if code != exitcode.SessionLocked {
				t.Fatalf("locked init exit %d, want %d (stderr %q)", code, exitcode.SessionLocked, stderr)
			}
			if out != "" || !strings.Contains(stderr, "session is locked") {
				t.Fatalf("locked init out=%q stderr=%q", out, stderr)
			}
			if _, err := os.Stat(filepath.Join(home, "local.db")); !os.IsNotExist(err) {
				t.Fatalf("locked init created a vault file: %v", err)
			}
			if _, err := os.Lstat(tc.ring); err == nil {
				t.Fatalf("locked init created keyring dir %s", tc.ring)
			}
		})
	}
	if data, err := os.ReadFile(parentFile); err != nil || string(data) != "unchanged" {
		t.Fatalf("locked init modified keyring parent: %q %v", data, err)
	}
}

// TestStatusDistinguishesUnavailableAndMissingKeyring pins the status
// contract from main: a missing keyring entry reports missing, while an
// unusable keyring backend reports unavailable with a safe diagnostic.
func TestStatusDistinguishesUnavailableAndMissingKeyring(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	key := bytes.Repeat([]byte{6}, 32)
	newLocalVaultAt(t, home, key)

	t.Run("missing entry", func(t *testing.T) {
		ring := filepath.Join(base, "missing-ring")
		setLocalEnvWithoutMaster(t, home, ring)
		p, err := config.Locate()
		if err != nil {
			t.Fatal(err)
		}
		spec, err := source.Resolve(p, "")
		if err != nil {
			t.Fatal(err)
		}
		st, code := collectLocalStatus(p, spec)
		if code != 0 || st.Key != "missing" || st.KeyError != "no keyring entry for this vault; set KEYREF_LOCAL_MASTER" {
			t.Fatalf("missing status = %+v, code %d", st, code)
		}
		code, out, stderr := invokeDispatch(t, "status", "--json")
		if code != 0 || stderr != "" || !strings.Contains(out, `"key":"missing"`) ||
			!strings.Contains(out, `"key_error":"no keyring entry for this vault; set KEYREF_LOCAL_MASTER"`) {
			t.Fatalf("missing status JSON exit %d out=%q stderr=%q", code, out, stderr)
		}
		code, out, stderr = invokeDispatch(t, "status")
		if code != 0 || stderr != "" || !strings.Contains(out, "key: missing (no keyring entry for this vault; set KEYREF_LOCAL_MASTER)") {
			t.Fatalf("missing status text exit %d out=%q stderr=%q", code, out, stderr)
		}
	})

	t.Run("unavailable backend", func(t *testing.T) {
		parentFile := filepath.Join(base, "ring-parent")
		if err := os.WriteFile(parentFile, []byte("unchanged"), 0o600); err != nil {
			t.Fatal(err)
		}
		ring := filepath.Join(parentFile, "ring")
		setLocalEnvWithoutMaster(t, home, ring)
		p, err := config.Locate()
		if err != nil {
			t.Fatal(err)
		}
		spec, err := source.Resolve(p, "")
		if err != nil {
			t.Fatal(err)
		}
		st, code := collectLocalStatus(p, spec)
		if code != 0 || st.Key != "unavailable" || st.KeyError != "could not read the OS keyring" {
			t.Fatalf("unavailable status = %+v, code %d", st, code)
		}
		if strings.Contains(st.KeyError, parentFile) || strings.Contains(st.KeyError, ring) || strings.Contains(st.KeyError, "no keyring entry") {
			t.Fatalf("unavailable diagnostic leaked or misclassified: %q", st.KeyError)
		}
		code, out, stderr := invokeDispatch(t, "status", "--json")
		if code != 0 || stderr != "" || !strings.Contains(out, `"key":"unavailable"`) ||
			!strings.Contains(out, `"key_error":"could not read the OS keyring"`) {
			t.Fatalf("unavailable status JSON exit %d out=%q stderr=%q", code, out, stderr)
		}
		if strings.Contains(out, parentFile) || strings.Contains(out, ring) {
			t.Fatalf("unavailable status JSON leaked a path: %q", out)
		}
		code, out, stderr = invokeDispatch(t, "status")
		if code != 0 || stderr != "" || !strings.Contains(out, "key: unavailable (could not read the OS keyring)") {
			t.Fatalf("unavailable status text exit %d out=%q stderr=%q", code, out, stderr)
		}
		if data, err := os.ReadFile(parentFile); err != nil || string(data) != "unchanged" {
			t.Fatalf("status modified keyring parent: %q %v", data, err)
		}
	})
}

func TestStatusAndDoctorWorkWhileLocked(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	key := bytes.Repeat([]byte{11}, 32)
	newLocalVaultAt(t, home, key)
	ring := filepath.Join(base, "ring")
	ks, err := localvault.NewDirStore(ring)
	if err != nil {
		t.Fatal(err)
	}
	vaultPath := filepath.Join(home, "local.db")
	storeID, err := local.ReadStoreID(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Set("keyref", "local-master-"+storeID, base64.StdEncoding.EncodeToString(key)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, localvault.LockFileName), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setLocalEnvWithoutMaster(t, home, ring)

	p, err := config.Locate()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := source.Resolve(p, "")
	if err != nil {
		t.Fatal(err)
	}
	st, code := collectLocalStatus(p, spec)
	if code != 0 || st.Key != "keyring" || st.Locked == nil || !*st.Locked {
		t.Fatalf("locked status = %+v, code %d", st, code)
	}
	report, err := inspectDoctor(p, "")
	if err != nil || report.KeyAvailable == nil || !*report.KeyAvailable || report.KeySource != "KEYREF_KEYRING_DIR" {
		t.Fatalf("locked doctor report = %+v, err %v", report, err)
	}
	code, out, stderr := invokeDispatch(t, "status", "--json")
	if code != 0 || stderr != "" || !strings.Contains(out, `"key":"keyring"`) || !strings.Contains(out, `"locked":true`) {
		t.Fatalf("locked status JSON exit %d out=%q stderr=%q", code, out, stderr)
	}
	code, out, stderr = invokeDispatch(t, "doctor", "--json")
	if code != 0 || stderr != "" || !strings.Contains(out, `"key_available":true`) {
		t.Fatalf("locked doctor JSON exit %d out=%q stderr=%q", code, out, stderr)
	}
}
