package localvault

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDirStoreRoundtrip(t *testing.T) {
	base := t.TempDir()
	st, err := NewDirStore(filepath.Join(base, "secrets"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := st.Get("keyref", "device-hpke-x25519"); !errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("get on empty store: %v, want ErrKeyringNotFound", err)
	}
	if err := st.Set("keyref", "device-hpke-x25519", "a2V5LW1hdGVyaWFs"); err != nil {
		t.Fatal(err)
	}
	got, err := st.Get("keyref", "device-hpke-x25519")
	if err != nil || got != "a2V5LW1hdGVyaWFs" {
		t.Fatalf("get: %q %v", got, err)
	}
	if err := st.Set("keyref", "device-sign-ed25519", "c2lnbg=="); err != nil {
		t.Fatal(err)
	}
	if err := st.Delete("keyref", "device-hpke-x25519"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get("keyref", "device-hpke-x25519"); !errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("get after delete: %v, want ErrKeyringNotFound", err)
	}
	if err := st.Delete("keyref", "device-hpke-x25519"); !errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("double delete: %v, want ErrKeyringNotFound", err)
	}
	if !errors.Is(ErrNotFound, ErrKeyringNotFound) {
		t.Fatal("ErrNotFound must alias ErrKeyringNotFound")
	}
}

// TestDirStorePermissions pins the 0700/0600 model (design.md §6.5).
func TestDirStorePermissions(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "secrets")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := NewDirStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Set("keyref", "../escape/attempt", "x"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("store dir mode %o, want 0700", fi.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected exactly one secret file, got %d", len(entries))
	}
	sf, err := entries[0].Info()
	if err != nil {
		t.Fatal(err)
	}
	if sf.Mode().Perm() != 0o600 {
		t.Fatalf("secret file mode %o, want 0600", sf.Mode().Perm())
	}
	// The hostile service/user pair must still resolve inside the store.
	if _, err := st.Get("keyref", "../escape/attempt"); err != nil {
		t.Fatalf("path-shaped user name broke the store: %v", err)
	}
}

func TestOSKeyringConformance(t *testing.T) {
	// Interface conformance compiled in; the live Keychain path is
	// exercised by manual runs on macOS only.
	var st SecretStore = OSKeyring{}
	_ = st
	_ = NewOSKeyring()
}

func TestOpenDirStoreReadOnlyHasNoSideEffects(t *testing.T) {
	base := t.TempDir()
	missing := filepath.Join(base, "missing-ring")
	st, err := OpenDirStoreReadOnly(missing)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get("keyref", "x"); !errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("Get on missing read-only dir: %v, want ErrKeyringNotFound", err)
	}
	if err := st.Set("keyref", "x", "val"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Set on read-only dir: %v, want ErrReadOnly", err)
	}
	if err := st.Delete("keyref", "x"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Delete on read-only dir: %v, want ErrReadOnly", err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("OpenDirStoreReadOnly created directory: %v", err)
	}

	existing := filepath.Join(base, "existing-ring")
	if err := os.Mkdir(existing, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDirStoreReadOnly(existing); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(existing)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("OpenDirStoreReadOnly changed dir mode to %o, want 0755", fi.Mode().Perm())
	}
}

func TestOpenKeyringSelection(t *testing.T) {
	base := t.TempDir()
	ringDir := filepath.Join(base, "ring")
	opts := Options{LookupEnv: mapLookup(map[string]string{EnvKeyringDir: ringDir})}
	st, err := OpenKeyring(opts, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.(*DirStore); !ok {
		t.Fatalf("read-only keyring = %T, want *DirStore", st)
	}
	if _, err := os.Stat(ringDir); !os.IsNotExist(err) {
		t.Fatalf("read-only keyring created dir: %v", err)
	}
	rw, err := OpenKeyring(opts, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rw.(*DirStore); !ok {
		t.Fatalf("writable keyring = %T, want *DirStore", rw)
	}
	fi, err := os.Stat(ringDir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("writable keyring dir: %v, %v", fi, err)
	}

	fake := newFakeKeyring()
	got, err := OpenKeyring(Options{Keyring: fake, LookupEnv: mapLookup(map[string]string{EnvKeyringDir: ringDir})}, true)
	if err != nil || got != fake {
		t.Fatalf("explicit keyring override = %T, %v", got, err)
	}

	osStore, err := OpenKeyring(Options{LookupEnv: mapLookup(map[string]string{})}, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := osStore.(OSKeyring); !ok {
		t.Fatalf("default keyring = %T, want OSKeyring", osStore)
	}
}
