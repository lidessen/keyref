package localvault

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lidessen/keyref/lib/local"
)

type fakeKeyring struct {
	entries map[string]string
	setErr  error
	getErr  error
	// setHook runs at the start of Set, before setErr is returned, so a
	// test can make the rollback path fail deterministically.
	setHook func()
	// anyGet reports every entry as present, so a caller's
	// never-overwrite guard can be exercised.
	anyGet bool
	gets   int
	sets   int
}

func newFakeKeyring() *fakeKeyring { return &fakeKeyring{entries: map[string]string{}} }

func (f *fakeKeyring) Set(service, user, secret string) error {
	f.sets++
	if f.setHook != nil {
		f.setHook()
	}
	if f.setErr != nil {
		return f.setErr
	}
	f.entries[service+"/"+user] = secret
	return nil
}

func (f *fakeKeyring) Get(service, user string) (string, error) {
	f.gets++
	if f.getErr != nil {
		return "", f.getErr
	}
	if f.anyGet {
		return base64.StdEncoding.EncodeToString(make([]byte, 32)), nil
	}
	if v, ok := f.entries[service+"/"+user]; ok {
		return v, nil
	}
	return "", ErrKeyringNotFound
}

func (f *fakeKeyring) Delete(service, user string) error {
	delete(f.entries, service+"/"+user)
	return nil
}

func mapLookup(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
	}
}

func noEnv(string) (string, bool) { return "", false }

func masterLookup(value string) func(string) (string, bool) {
	return func(key string) (string, bool) {
		if key == EnvMaster {
			return value, true
		}
		return "", false
	}
}

func newPrivateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func randomKey(t *testing.T) []byte {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key
}

func encodedKey(t *testing.T) (string, []byte) {
	t.Helper()
	key := randomKey(t)
	return base64.StdEncoding.EncodeToString(key), key
}

func writeSources(t *testing.T, home, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(home, SourcesFileName), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func createVaultAt(t *testing.T, path string, key []byte) {
	t.Helper()
	st, err := local.Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func mustStoreID(t *testing.T, path string) string {
	t.Helper()
	id, err := local.ReadStoreID(path)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

type fileSnap struct {
	mode  os.FileMode
	mtime time.Time
	sum   string
	isDir bool
}

type fsSnap struct {
	exists bool
	files  map[string]fileSnap
}

func snapshotDir(t *testing.T, root string) fsSnap {
	t.Helper()
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return fsSnap{exists: false, files: map[string]fileSnap{}}
	}
	if err != nil {
		t.Fatal(err)
	}
	snap := fsSnap{exists: true, files: map[string]fileSnap{}}
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return err
		}
		fs := fileSnap{mode: fi.Mode().Perm(), mtime: fi.ModTime(), isDir: fi.IsDir()}
		if fi.Mode().IsRegular() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			fs.sum = hex.EncodeToString(sum[:])
		}
		snap.files[rel] = fs
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = info
	return snap
}

func assertSnapshotEqual(t *testing.T, label string, before, after fsSnap) {
	t.Helper()
	if before.exists != after.exists {
		t.Fatalf("%s: dir existence changed from %v to %v", label, before.exists, after.exists)
	}
	if len(before.files) != len(after.files) {
		var bk, ak []string
		for k := range before.files {
			bk = append(bk, k)
		}
		for k := range after.files {
			ak = append(ak, k)
		}
		sort.Strings(bk)
		sort.Strings(ak)
		t.Fatalf("%s: file tree changed\n  before: %v\n  after:  %v", label, bk, ak)
	}
	for k, bv := range before.files {
		av, ok := after.files[k]
		if !ok {
			t.Fatalf("%s: missing path %q after operation", label, k)
		}
		if bv.isDir != av.isDir || bv.mode != av.mode || !bv.mtime.Equal(av.mtime) || bv.sum != av.sum {
			t.Fatalf("%s: path %q changed:\n  before: %+v\n  after:  %+v", label, k, bv, av)
		}
	}
}

func TestDefaultHome(t *testing.T) {
	base := t.TempDir()
	missing := filepath.Join(base, "missing-home")
	got, err := DefaultHome(mapLookup(map[string]string{EnvHome: missing}))
	if err != nil || got != missing {
		t.Fatalf("KEYREF_HOME home = %q, %v", got, err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("DefaultHome created the missing dir: %v", err)
	}

	got, err = DefaultHome(mapLookup(map[string]string{EnvHome: ""}))
	if err != nil {
		t.Fatal(err)
	}
	configDir, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(configDir, "keyref"); got != want {
		t.Fatalf("default home = %q, want %q", got, want)
	}

	t.Setenv(EnvHome, missing)
	got, err = DefaultHome(nil)
	if err != nil || got != missing {
		t.Fatalf("nil lookup home = %q, %v", got, err)
	}
}

func TestResolvePathPrecedence(t *testing.T) {
	home := newPrivateDir(t)
	workDir := newPrivateDir(t)
	workPath := filepath.Join(workDir, "work.db")
	explicit := filepath.Join(workDir, "explicit.db")
	sources, err := json.Marshal(map[string]any{
		"default": "work",
		"sources": map[string]any{
			"work": map[string]any{"kind": "local", "path": workPath},
			"team": map[string]any{"kind": "local"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeSources(t, home, string(sources))

	cases := []struct {
		name    string
		opts    Options
		want    Location
		wantErr error
	}{
		{
			name: "configured default",
			opts: Options{Home: home, LookupEnv: noEnv},
			want: Location{Name: "work", Path: workPath, Home: home, Reason: ReasonConfigured},
		},
		{
			name: "environment beats configured default",
			opts: Options{Home: home, LookupEnv: mapLookup(map[string]string{EnvVault: "team"})},
			want: Location{Name: "team", Path: filepath.Join(home, "team.db"), Home: home, Reason: ReasonEnv},
		},
		{
			name: "vault option beats environment",
			opts: Options{Home: home, Vault: "local", LookupEnv: mapLookup(map[string]string{EnvVault: "team"})},
			want: Location{Name: LocalName, Path: filepath.Join(home, LocalDBFileName), Home: home, Reason: ReasonVault},
		},
		{
			name: "explicit path beats everything",
			opts: Options{Home: home, VaultPath: explicit, Vault: "", LookupEnv: mapLookup(map[string]string{EnvVault: "work"})},
			want: Location{Path: explicit, Home: home, Reason: ReasonExplicitPath},
		},
		{
			name:    "vault and path are mutually exclusive",
			opts:    Options{Home: home, Vault: "local", VaultPath: explicit, LookupEnv: noEnv},
			wantErr: ErrInvalidConfig,
		},
		{
			name:    "relative explicit path",
			opts:    Options{Home: home, VaultPath: "relative.db", LookupEnv: noEnv},
			wantErr: ErrInvalidConfig,
		},
		{
			name:    "unknown vault",
			opts:    Options{Home: home, Vault: "nope", LookupEnv: noEnv},
			wantErr: ErrUnknownVault,
		},
		{
			name:    "explicit sync vault",
			opts:    Options{Home: home, Vault: SyncName, LookupEnv: noEnv},
			wantErr: ErrNotLocalVault,
		},
		{
			name:    "environment remote vault",
			opts:    Options{Home: home, LookupEnv: mapLookup(map[string]string{EnvVault: RemoteName})},
			wantErr: ErrNotLocalVault,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolvePath(tc.opts)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ResolvePath = %+v, %v; want %v", got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("ResolvePath = %+v, want %+v", got, tc.want)
			}
		})
	}

	// Fresh directory falls back to the built-in local vault without writing.
	fresh := filepath.Join(t.TempDir(), "fresh-home")
	before := snapshotDir(t, fresh)
	loc, err := ResolvePath(Options{Home: fresh, LookupEnv: noEnv})
	if err != nil {
		t.Fatal(err)
	}
	if loc.Name != LocalName || loc.Path != filepath.Join(fresh, LocalDBFileName) || loc.Reason != ReasonBuiltinLocal {
		t.Fatalf("fresh location = %+v", loc)
	}
	assertSnapshotEqual(t, "ResolvePath fresh", before, snapshotDir(t, fresh))

	// A saved sync default fails as a non-local vault.
	syncHome := newPrivateDir(t)
	writeSources(t, syncHome, `{"default":"sync"}`)
	if _, err := ResolvePath(Options{Home: syncHome, LookupEnv: noEnv}); !errors.Is(err, ErrNotLocalVault) {
		t.Fatalf("sync default = %v, want ErrNotLocalVault", err)
	}

	// Resolution never mutates an existing configuration.
	before = snapshotDir(t, home)
	for i := 0; i < 2; i++ {
		if _, err := ResolvePath(Options{Home: home, LookupEnv: noEnv}); err != nil {
			t.Fatal(err)
		}
	}
	assertSnapshotEqual(t, "ResolvePath configured", before, snapshotDir(t, home))
}

func TestLoadSourcesStrict(t *testing.T) {
	home := newPrivateDir(t)
	cfg, err := LoadSources(home)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Default != LocalName || cfg.HasDefault || len(cfg.Entries) != 3 {
		t.Fatalf("fresh sources = %+v", cfg)
	}
	if _, err := os.Stat(filepath.Join(home, SourcesFileName)); !os.IsNotExist(err) {
		t.Fatalf("LoadSources created sources.json: %v", err)
	}

	writeSources(t, home, `{"default":"work","sources":{"work":{"kind":"local"}}}`)
	cfg, err = LoadSources(home)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Default != "work" || !cfg.HasDefault || cfg.Entries["work"].Path != filepath.Join(home, "work.db") {
		t.Fatalf("configured sources = %+v", cfg)
	}

	bad := []struct {
		name       string
		body       string
		builtin    bool
		unknownDef bool
	}{
		{"unknown field", `{"default":"local","bogus":true}`, false, false},
		{"unknown nested field", `{"sources":{"x":{"kind":"local","path":"/tmp/x.db","extra":1}}}`, false, false},
		{"unknown default", `{"default":"nope"}`, false, true},
		{"unknown kind", `{"sources":{"x":{"kind":"cloud","path":"/tmp/x.db"}}}`, false, false},
		{"empty kind", `{"sources":{"x":{"path":"/tmp/x.db"}}}`, false, false},
		{"relative path", `{"sources":{"x":{"kind":"local","path":"relative.db"}}}`, false, false},
		{"built-in local override", `{"sources":{"local":{"kind":"local","path":"/tmp/x.db"}}}`, true, false},
		{"built-in sync override", `{"sources":{"sync":{"kind":"local","path":"/tmp/x.db"}}}`, true, false},
		{"built-in remote override", `{"sources":{"remote":{"kind":"local","path":"/tmp/x.db"}}}`, true, false},
		{"invalid name", `{"sources":{"BadName":{"kind":"local","path":"/tmp/x.db"}}}`, false, false},
		{"corrupt JSON", `{not json`, false, false},
		{"trailing content", `{"default":"local"}{}`, false, false},
		{"top-level null", `null`, false, false},
		{"top-level array", `[]`, false, false},
		{"top-level string", `"local"`, false, false},
		{"top-level number", `123`, false, false},
		{"empty file", ``, false, false},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			writeSources(t, home, tc.body)
			_, err := LoadSources(home)
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("LoadSources(%s) = %v, want ErrInvalidConfig", tc.body, err)
			}
			if tc.builtin && !errors.Is(err, ErrBuiltIn) {
				t.Fatalf("built-in override = %v, want ErrBuiltIn", err)
			}
			if tc.unknownDef && !errors.Is(err, ErrUnknownVault) {
				t.Fatalf("unknown default = %v, want ErrUnknownVault", err)
			}
		})
	}
}

func TestLoadSourcesErrorsDoNotEchoConfigValues(t *testing.T) {
	home := newPrivateDir(t)
	cases := []struct {
		name   string
		body   string
		marker string
	}{
		{"invalid kind", `{"sources":{"x":{"kind":"synth-secret-kind-marker","path":"/tmp/x.db"}}}`, "synth-secret-kind-marker"},
		{"unknown default", `{"default":"synth-secret-default-marker"}`, "synth-secret-default-marker"},
		{"built-in override", `{"sources":{"local":{"kind":"local","path":"/tmp/x.db"}}}`, ""},
		{"invalid source name", `{"sources":{"SynthSecretNameMarker":{"kind":"local","path":"/tmp/x.db"}}}`, "SynthSecretNameMarker"},
		{"relative path", `{"sources":{"synthname":{"kind":"local","path":"synth-secret-path-marker.db"}}}`, "synth-secret-path-marker"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeSources(t, home, tc.body)
			_, err := LoadSources(home)
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("LoadSources = %v, want ErrInvalidConfig", err)
			}
			if tc.marker != "" && strings.Contains(err.Error(), tc.marker) {
				t.Fatalf("error echoed raw configuration value %q: %q", tc.marker, err.Error())
			}
		})
	}

	// A top-level null must not silently select the built-in local vault.
	writeSources(t, home, `null`)
	before := snapshotDir(t, home)
	if _, err := ResolvePath(Options{Home: home, LookupEnv: noEnv}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("top-level null = %v, want ErrInvalidConfig", err)
	}
	assertSnapshotEqual(t, "top-level null", before, snapshotDir(t, home))
}

func TestResolvePathCorruptSourcesFailsClosed(t *testing.T) {
	home := newPrivateDir(t)
	writeSources(t, home, `{"default":"local","secret":"synthetic-marker"`)
	before := snapshotDir(t, home)
	_, err := ResolvePath(Options{Home: home, LookupEnv: noEnv})
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("corrupt sources = %v, want ErrInvalidConfig", err)
	}
	if _, statErr := os.Stat(filepath.Join(home, LocalDBFileName)); !os.IsNotExist(statErr) {
		t.Fatalf("corrupt sources fell back to local vault: %v", statErr)
	}
	if strings.Contains(err.Error(), "synthetic-marker") {
		t.Fatalf("configuration error leaked raw content: %q", err.Error())
	}
	assertSnapshotEqual(t, "corrupt ResolvePath", before, snapshotDir(t, home))

	// An explicit path does not consult sources.json at all.
	explicit := filepath.Join(t.TempDir(), "vault.db")
	loc, err := ResolvePath(Options{Home: home, VaultPath: explicit, LookupEnv: noEnv})
	if err != nil || loc.Path != explicit {
		t.Fatalf("explicit path over corrupt sources = %+v, %v", loc, err)
	}
}

func TestKeyEnvironmentPrecedenceAndFailClosed(t *testing.T) {
	dir := newPrivateDir(t)
	path := filepath.Join(dir, "vault.db")
	key := randomKey(t)
	createVaultAt(t, path, key)
	id := mustStoreID(t, path)

	envEncoded, envKeyBytes := encodedKey(t)
	ks := newFakeKeyring()
	// A different keyring key proves the environment completely wins.
	ks.entries[keyringService+"/"+keyringPrefix+id] = base64.StdEncoding.EncodeToString(randomKey(t))

	opts := Options{Home: dir, LookupEnv: masterLookup(envEncoded), Keyring: ks}
	got, err := Key(opts, path)
	if err != nil {
		t.Fatal(err)
	}
	defer wipeKey(got)
	if !bytes.Equal(got, envKeyBytes) {
		t.Fatal("the environment key was not used")
	}
	if ks.gets != 0 {
		t.Fatalf("Key consulted the keyring despite a valid environment override (%d gets)", ks.gets)
	}
	if src, err := KeySource(opts, path); err != nil || src != EnvMaster {
		t.Fatalf("KeySource with environment = %q, %v", src, err)
	}
	if ks.gets != 0 {
		t.Fatalf("KeySource consulted the keyring despite a valid environment override (%d gets)", ks.gets)
	}

	// Malformed environment overrides fail closed without touching the keyring
	// or the vault, even when the keyring holds a valid key.
	ksValid := newFakeKeyring()
	ksValid.entries[keyringService+"/"+keyringPrefix+id] = base64.StdEncoding.EncodeToString(key)
	badKeys := []string{
		"",
		"not-base64",
		base64.StdEncoding.EncodeToString(make([]byte, 31)),
		base64.StdEncoding.EncodeToString(make([]byte, 33)),
		strings.Repeat("!", 44),
		base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n",
	}
	for _, bad := range badKeys {
		badOpts := Options{Home: dir, LookupEnv: masterLookup(bad), Keyring: ksValid}
		_, err := Key(badOpts, path)
		if !errors.Is(err, ErrKey) {
			t.Fatalf("malformed key %q: %v, want ErrKey", bad, err)
		}
		if strings.Contains(err.Error(), bad) && bad != "" {
			t.Fatalf("Key leaked the raw environment value: %q", err.Error())
		}
		if _, err := KeySource(badOpts, path); !errors.Is(err, ErrInvalidEnvKey) {
			t.Fatalf("KeySource malformed key %q: %v, want ErrInvalidEnvKey", bad, err)
		}
		if ksValid.gets != 0 {
			t.Fatalf("malformed environment key %q fell back to the keyring", bad)
		}
	}

	// Keyring fallback uses service "keyref" and user "local-master-<store id>".
	ks.entries[keyringService+"/"+keyringPrefix+id] = base64.StdEncoding.EncodeToString(key)
	keyringOpts := Options{Home: dir, LookupEnv: noEnv, Keyring: ks}
	got, err = Key(keyringOpts, path)
	if err != nil {
		t.Fatal(err)
	}
	defer wipeKey(got)
	if !bytes.Equal(got, key) {
		t.Fatal("wrong key returned from the keyring")
	}
	if src, err := KeySource(keyringOpts, path); err != nil || src != "keyring" {
		t.Fatalf("KeySource keyring = %q, %v", src, err)
	}

	// Store IDs bind keys to one vault.
	otherDir := newPrivateDir(t)
	otherPath := filepath.Join(otherDir, "other.db")
	createVaultAt(t, otherPath, randomKey(t))
	if _, err := Key(keyringOpts, otherPath); !errors.Is(err, ErrKey) {
		t.Fatalf("cross-vault key read = %v, want ErrKey", err)
	}

	// Missing key and missing vault are distinct through errors.Is.
	if _, err := Key(Options{Home: dir, LookupEnv: noEnv, Keyring: newFakeKeyring()}, path); !errors.Is(err, ErrKey) {
		t.Fatalf("missing key = %v", err)
	}
	if _, err := KeySource(Options{Home: dir, LookupEnv: noEnv, Keyring: newFakeKeyring()}, path); !errors.Is(err, ErrKey) {
		t.Fatalf("missing key source = %v", err)
	}
	missing := filepath.Join(dir, "missing.db")
	if _, err := Key(keyringOpts, missing); !errors.Is(err, ErrKey) || !errors.Is(err, local.ErrStoreNotFound) {
		t.Fatalf("missing vault key = %v, want ErrKey and local.ErrStoreNotFound", err)
	}
	if _, err := KeySource(keyringOpts, missing); !errors.Is(err, ErrKey) || !errors.Is(err, local.ErrStoreNotFound) {
		t.Fatalf("missing vault key source = %v, want ErrKey and local.ErrStoreNotFound", err)
	}

	// Malformed keyring entries are classified without echoing the stored value.
	malformed := base64.StdEncoding.EncodeToString([]byte("short"))
	ksBad := newFakeKeyring()
	ksBad.entries[keyringService+"/"+keyringPrefix+id] = malformed
	_, err = Key(Options{Home: dir, LookupEnv: noEnv, Keyring: ksBad}, path)
	if !errors.Is(err, ErrKey) {
		t.Fatalf("malformed keyring entry = %v, want ErrKey", err)
	}
	if strings.Contains(err.Error(), malformed) {
		t.Fatalf("Key leaked the keyring value: %q", err.Error())
	}
}

func TestKeySourceDistinguishesUnavailableFromMissing(t *testing.T) {
	base := newPrivateDir(t)
	home := newPrivateDir(t)
	path := filepath.Join(home, "vault.db")
	createVaultAt(t, path, randomKey(t))

	// An unusable keyring directory is a backend failure, not a missing entry.
	parentFile := filepath.Join(base, "ring-parent")
	if err := os.WriteFile(parentFile, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	badRing := filepath.Join(parentFile, "ring")
	_, err := KeySource(Options{
		Home:      home,
		LookupEnv: mapLookup(map[string]string{EnvKeyringDir: badRing}),
	}, path)
	if !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("unusable keyring dir = %v, want ErrKeyringUnavailable", err)
	}
	if !errors.Is(err, ErrKey) {
		t.Fatalf("unusable keyring dir = %v, want ErrKey compatibility", err)
	}
	if errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("unusable keyring dir misclassified as missing entry: %v", err)
	}
	if err.Error() != "could not read the OS keyring" {
		t.Fatalf("unusable keyring diagnostic = %q", err.Error())
	}
	if strings.Contains(err.Error(), parentFile) || strings.Contains(err.Error(), badRing) {
		t.Fatalf("unavailable diagnostic leaked a path: %q", err.Error())
	}

	// Absent entry (missing keyring directory or empty directory) is a
	// missing key, not an unavailable backend.
	for _, tc := range []struct {
		name string
		ring string
	}{
		{"missing keyring dir", filepath.Join(base, "missing-ring")},
		{"empty keyring dir", filepath.Join(base, "empty-ring")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "empty keyring dir" {
				if err := os.Mkdir(tc.ring, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			_, err := KeySource(Options{
				Home:      home,
				LookupEnv: mapLookup(map[string]string{EnvKeyringDir: tc.ring}),
			}, path)
			if !errors.Is(err, ErrKey) {
				t.Fatalf("missing entry = %v, want ErrKey", err)
			}
			if errors.Is(err, ErrKeyringUnavailable) {
				t.Fatalf("missing entry reported unavailable: %v", err)
			}
			if err.Error() != "no keyring entry for this vault" {
				t.Fatalf("missing entry diagnostic = %q", err.Error())
			}
		})
	}

	// The same distinction holds for an injected backend error.
	ks := newFakeKeyring()
	ks.getErr = errors.New("synthetic-backend-down-marker")
	_, err = KeySource(Options{Home: home, LookupEnv: noEnv, Keyring: ks}, path)
	if !errors.Is(err, ErrKeyringUnavailable) || !errors.Is(err, ErrKey) {
		t.Fatalf("backend read error = %v, want ErrKeyringUnavailable and ErrKey", err)
	}
	if strings.Contains(err.Error(), "synthetic-backend-down-marker") {
		t.Fatalf("backend error leaked cause: %q", err.Error())
	}
	_, err = KeySource(Options{Home: home, LookupEnv: noEnv, Keyring: newFakeKeyring()}, path)
	if !errors.Is(err, ErrKey) || errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("missing injected entry = %v, want missing ErrKey only", err)
	}
}

func TestKeyAndCreateEnforceSessionLock(t *testing.T) {
	home := newPrivateDir(t)
	vaultPath := filepath.Join(home, "vault.db")
	key := randomKey(t)
	createVaultAt(t, vaultPath, key)
	encoded := base64.StdEncoding.EncodeToString(key)
	if err := os.WriteFile(filepath.Join(home, LockFileName), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		opts Options
	}{
		{"environment key", Options{Home: home, LookupEnv: masterLookup(encoded)}},
		{"malformed environment", Options{Home: home, LookupEnv: masterLookup("bad")}},
	} {
		t.Run("Key "+tc.name, func(t *testing.T) {
			if _, err := Key(tc.opts, vaultPath); !errors.Is(err, ErrVaultLocked) {
				t.Fatalf("Key = %v, want ErrVaultLocked", err)
			}
		})
	}
	ks := newFakeKeyring()
	if _, err := Key(Options{Home: home, LookupEnv: noEnv, Keyring: ks}, vaultPath); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("Key keyring = %v, want ErrVaultLocked", err)
	}
	if ks.gets != 0 {
		t.Fatal("Key accessed the keyring while locked")
	}
	unlockedKey := Options{Home: home, LookupEnv: masterLookup(encoded), AllowLocked: true}
	got, err := Key(unlockedKey, vaultPath)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("AllowLocked Key = %x, %v", got, err)
	}
	wipeKey(got)

	createPath := filepath.Join(home, "created.db")
	createOpts := Options{Home: home, VaultPath: createPath, LookupEnv: masterLookup(encoded)}
	if _, _, err := Create(createOpts); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("Create locked = %v, want ErrVaultLocked", err)
	}
	if _, err := os.Stat(createPath); !os.IsNotExist(err) {
		t.Fatalf("locked Create created a vault file: %v", err)
	}
	ksCreate := newFakeKeyring()
	if _, _, err := Create(Options{Home: home, VaultPath: createPath, LookupEnv: noEnv, Keyring: ksCreate}); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("Create keyring locked = %v, want ErrVaultLocked", err)
	}
	if ksCreate.gets != 0 || ksCreate.sets != 0 {
		t.Fatal("locked Create touched the keyring")
	}
	if _, err := os.Stat(createPath); !os.IsNotExist(err) {
		t.Fatalf("locked keyring Create created a vault file: %v", err)
	}
	allowedCreate := createOpts
	allowedCreate.AllowLocked = true
	created, _, err := Create(allowedCreate)
	if err != nil {
		t.Fatalf("AllowLocked Create: %v", err)
	}
	if err := created.Close(); err != nil {
		t.Fatal(err)
	}

	atPath := filepath.Join(home, "at.db")
	atOpts := Options{Home: home, LookupEnv: masterLookup(encoded)}
	if _, err := CreateAt(atOpts, Location{Path: atPath, Home: home}); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("CreateAt locked = %v, want ErrVaultLocked", err)
	}
	if _, err := os.Stat(atPath); !os.IsNotExist(err) {
		t.Fatalf("locked CreateAt created a vault file: %v", err)
	}
	atOpts.AllowLocked = true
	atVault, err := CreateAt(atOpts, Location{Path: atPath, Home: home})
	if err != nil {
		t.Fatalf("AllowLocked CreateAt: %v", err)
	}
	if err := atVault.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestEnvironmentKeyPrecedesKeyringAcrossAPIs(t *testing.T) {
	base := newPrivateDir(t)
	home := newPrivateDir(t)
	path := filepath.Join(home, "vault.db")
	key := randomKey(t)
	encoded := base64.StdEncoding.EncodeToString(key)
	createVaultAt(t, path, key)
	st, err := local.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	const secretValue = "synthetic-env-precedence-secret"
	if _, err := st.Put(context.Background(), "tok", []byte(secretValue), local.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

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
			opts := Options{
				Home:      home,
				VaultPath: path,
				LookupEnv: mapLookup(map[string]string{EnvMaster: encoded, EnvKeyringDir: tc.ring}),
			}
			got, err := Key(opts, path)
			if err != nil || !bytes.Equal(got, key) {
				t.Fatalf("Key = %x, %v", got, err)
			}
			wipeKey(got)
			if src, err := KeySource(opts, path); err != nil || src != EnvMaster {
				t.Fatalf("KeySource = %q, %v", src, err)
			}
			ro, err := OpenReadOnly(opts)
			if err != nil {
				t.Fatalf("OpenReadOnly: %v", err)
			}
			if err := ro.Close(); err != nil {
				t.Fatal(err)
			}
			rw, err := Open(opts)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if _, err := rw.Put(context.Background(), "written", []byte("fresh"), local.PutOptions{}); err != nil {
				rw.Close()
				t.Fatalf("Open write: %v", err)
			}
			if err := rw.Close(); err != nil {
				t.Fatal(err)
			}
			seen := false
			if err := UseSecret(context.Background(), opts, "tok", func(value []byte) error {
				seen = string(value) == secretValue
				return nil
			}); err != nil || !seen {
				t.Fatalf("UseSecret seen=%v err=%v", seen, err)
			}
			if _, err := os.Lstat(tc.ring); err == nil {
				t.Fatalf("API created keyring dir %s", tc.ring)
			}

			// Malformed environment values fail closed before any keyring
			// access is attempted.
			badOpts := Options{
				Home:      home,
				VaultPath: path,
				LookupEnv: mapLookup(map[string]string{EnvMaster: "", EnvKeyringDir: tc.ring}),
			}
			if _, err := Key(badOpts, path); !errors.Is(err, ErrKey) {
				t.Fatalf("malformed Key = %v, want ErrKey", err)
			}
			if _, err := KeySource(badOpts, path); !errors.Is(err, ErrInvalidEnvKey) {
				t.Fatalf("malformed KeySource = %v, want ErrInvalidEnvKey", err)
			}
			if _, err := OpenReadOnly(badOpts); !errors.Is(err, ErrKey) {
				t.Fatalf("malformed OpenReadOnly = %v, want ErrKey", err)
			}
			if _, err := Open(badOpts); !errors.Is(err, ErrKey) {
				t.Fatalf("malformed Open = %v, want ErrKey", err)
			}
		})
	}
	if data, err := os.ReadFile(parentFile); err != nil || string(data) != "unchanged" {
		t.Fatalf("keyring parent modified: %q %v", data, err)
	}
}

func TestLockFailsClosed(t *testing.T) {
	home := newPrivateDir(t)
	path := filepath.Join(home, "vault.db")
	key := randomKey(t)
	createVaultAt(t, path, key)
	encoded := base64.StdEncoding.EncodeToString(key)
	st, err := local.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(context.Background(), "tok", []byte("synthetic-secret"), local.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, LockFileName), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := Options{Home: home, VaultPath: path, LookupEnv: masterLookup(encoded)}
	if _, err := OpenReadOnly(opts); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("locked OpenReadOnly = %v, want ErrVaultLocked", err)
	}
	if _, err := Open(opts); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("locked Open = %v, want ErrVaultLocked", err)
	}
	called := false
	if err := UseSecret(context.Background(), opts, "tok", func([]byte) error { called = true; return nil }); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("locked UseSecret = %v, want ErrVaultLocked", err)
	}
	if called {
		t.Fatal("locked UseSecret ran the callback")
	}
	if err := UseLogin(context.Background(), opts, "tok", func(_, _ []byte) error { called = true; return nil }); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("locked UseLogin = %v, want ErrVaultLocked", err)
	}
	if called {
		t.Fatal("locked UseLogin ran the callback")
	}

	unlocked := opts
	unlocked.AllowLocked = true
	vault, err := OpenReadOnly(unlocked)
	if err != nil {
		t.Fatalf("AllowLocked OpenReadOnly: %v", err)
	}
	if err := vault.Close(); err != nil {
		t.Fatal(err)
	}

	// A stat error other than "missing" also fails closed.
	notDir := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	badHome := Options{Home: notDir, VaultPath: path, LookupEnv: masterLookup(encoded)}
	if _, err := OpenReadOnly(badHome); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("lock stat error = %v, want ErrVaultLocked", err)
	}
	if !IsLocked(notDir) {
		t.Fatal("IsLocked must fail closed on a non-ErrNotExist stat error")
	}
	if IsLocked(filepath.Join(t.TempDir(), "missing-home")) {
		t.Fatal("IsLocked reported a missing directory as locked")
	}
}

func TestLockRejectsDanglingSymlinkAndPrecedesKeyring(t *testing.T) {
	home := newPrivateDir(t)
	path := filepath.Join(home, "vault.db")
	key := randomKey(t)
	createVaultAt(t, path, key)
	lock := filepath.Join(home, LockFileName)
	if err := os.Symlink(filepath.Join(home, "missing-lock-target"), lock); err != nil {
		t.Fatal(err)
	}
	if !IsLocked(home) {
		t.Fatal("dangling lock symlink was not reported as locked")
	}
	encoded := base64.StdEncoding.EncodeToString(key)
	if _, err := OpenReadOnly(Options{Home: home, VaultPath: path, LookupEnv: masterLookup(encoded)}); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("dangling symlink OpenReadOnly = %v, want ErrVaultLocked", err)
	}
	if _, err := Open(Options{Home: home, VaultPath: path, LookupEnv: masterLookup(encoded)}); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("dangling symlink Open = %v, want ErrVaultLocked", err)
	}

	// Even with no environment key and an unusable or missing keyring
	// directory, the lock check wins and touches no keyring filesystem.
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := newPrivateDir(t)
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
			opts := Options{Home: home, VaultPath: path, LookupEnv: mapLookup(map[string]string{EnvKeyringDir: tc.ring})}
			if _, err := OpenReadOnly(opts); !errors.Is(err, ErrVaultLocked) {
				t.Fatalf("locked read-only = %v, want ErrVaultLocked", err)
			}
			if _, err := Open(opts); !errors.Is(err, ErrVaultLocked) {
				t.Fatalf("locked writable = %v, want ErrVaultLocked", err)
			}
			if err := UseSecret(context.Background(), opts, "tok", func([]byte) error { return nil }); !errors.Is(err, ErrVaultLocked) {
				t.Fatalf("locked UseSecret = %v, want ErrVaultLocked", err)
			}
			if _, err := os.Lstat(tc.ring); err == nil {
				t.Fatalf("locked command created keyring dir %s", tc.ring)
			}
		})
	}
	if data, err := os.ReadFile(parentFile); err != nil || string(data) != "unchanged" {
		t.Fatalf("locked command modified keyring parent: %q %v", data, err)
	}
}

func TestOpenReadOnlyUseSecretUseLogin(t *testing.T) {
	home := newPrivateDir(t)
	path := filepath.Join(home, "vault.db")
	key := randomKey(t)
	encoded := base64.StdEncoding.EncodeToString(key)
	createVaultAt(t, path, key)
	st, err := local.Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	const secretValue = "synthetic-secret-value-not-real"
	const password = "synthetic-password-not-real"
	user := "person"
	if _, err := st.Put(context.Background(), "tok", []byte(secretValue), local.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(context.Background(), "login", []byte(password), local.PutOptions{Username: &user}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	opts := Options{Home: home, VaultPath: path, LookupEnv: masterLookup(encoded)}
	before := snapshotDir(t, home)

	vault, err := OpenReadOnly(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.Put(context.Background(), "new", []byte("x"), local.PutOptions{}); !errors.Is(err, local.ErrReadOnly) {
		t.Fatalf("Put on OpenReadOnly = %v, want local.ErrReadOnly", err)
	}
	if err := vault.Close(); err != nil {
		t.Fatal(err)
	}

	calls := 0
	var observed []byte
	if err := UseSecret(context.Background(), opts, "tok", func(value []byte) error {
		calls++
		observed = append([]byte(nil), value...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || string(observed) != secretValue {
		t.Fatalf("UseSecret observed %q after %d calls", observed, calls)
	}
	if err := UseSecret(context.Background(), opts, "absent", func([]byte) error { return nil }); !errors.Is(err, local.ErrNotFound) {
		t.Fatalf("UseSecret absent = %v, want local.ErrNotFound", err)
	}
	sentinel := errors.New("callback stopped")
	if err := UseSecret(context.Background(), opts, "tok", func([]byte) error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("UseSecret callback error = %v, want sentinel", err)
	}
	if err := UseSecret(context.Background(), opts, "tok", nil); !errors.Is(err, local.ErrInvalidStore) {
		t.Fatalf("UseSecret nil callback = %v, want local.ErrInvalidStore", err)
	}

	var gotUser, gotPass []byte
	if err := UseLogin(context.Background(), opts, "login", func(username, password []byte) error {
		gotUser = append([]byte(nil), username...)
		gotPass = append([]byte(nil), password...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if string(gotUser) != user || string(gotPass) != password {
		t.Fatalf("UseLogin = %q/%q", gotUser, gotPass)
	}
	if err := UseLogin(context.Background(), opts, "tok", func(_, _ []byte) error { return nil }); !errors.Is(err, local.ErrNotLogin) {
		t.Fatalf("UseLogin on secret = %v, want local.ErrNotLogin", err)
	}

	if src, err := KeySource(opts, path); err != nil || src != EnvMaster {
		t.Fatalf("KeySource = %q, %v", src, err)
	}
	assertSnapshotEqual(t, "read-only API", before, snapshotDir(t, home))

	// Error classification preserves local.Err* sentinels.
	missing := filepath.Join(home, "missing.db")
	if _, err := OpenReadOnly(Options{Home: home, VaultPath: missing, LookupEnv: masterLookup(encoded)}); !errors.Is(err, local.ErrStoreNotFound) {
		t.Fatalf("missing vault open = %v, want local.ErrStoreNotFound", err)
	}
	wrongEnv := base64.StdEncoding.EncodeToString(randomKey(t))
	if _, err := OpenReadOnly(Options{Home: home, VaultPath: path, LookupEnv: masterLookup(wrongEnv)}); !errors.Is(err, local.ErrInvalidKey) {
		t.Fatalf("wrong key open = %v, want local.ErrInvalidKey", err)
	} else if strings.Contains(err.Error(), wrongEnv) {
		t.Fatalf("wrong-key error leaked the environment key: %q", err.Error())
	}
	if err := os.Chmod(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReadOnly(opts); !errors.Is(err, local.ErrInsecurePermissions) {
		t.Fatalf("public directory open = %v, want local.ErrInsecurePermissions", err)
	}
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}

	// Writable Open can write; read-only sees the new row.
	rw, err := Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rw.Put(context.Background(), "written", []byte("fresh"), local.PutOptions{}); err != nil {
		rw.Close()
		t.Fatal(err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
	seen := false
	if err := UseSecret(context.Background(), opts, "written", func(value []byte) error {
		seen = string(value) == "fresh"
		return nil
	}); err != nil || !seen {
		t.Fatalf("writable roundtrip: seen=%v err=%v", seen, err)
	}
}

func TestReadOnlyKeyringDirHasNoSideEffects(t *testing.T) {
	base := newPrivateDir(t)
	home := newPrivateDir(t)
	ringDir := filepath.Join(base, "ring")
	ks, err := NewDirStore(ringDir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "vault.db")
	key := randomKey(t)
	createVaultAt(t, path, key)
	id := mustStoreID(t, path)
	if err := ks.Set(keyringService, keyringPrefix+id, base64.StdEncoding.EncodeToString(key)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ringDir, 0o755); err != nil {
		t.Fatal(err)
	}
	opts := Options{Home: home, VaultPath: path, LookupEnv: mapLookup(map[string]string{EnvKeyringDir: ringDir})}

	beforeHome := snapshotDir(t, home)
	beforeRing := snapshotDir(t, ringDir)
	vault, err := OpenReadOnly(opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Close(); err != nil {
		t.Fatal(err)
	}
	if src, err := KeySource(opts, path); err != nil || src != "keyring" {
		t.Fatalf("KeySource = %q, %v", src, err)
	}
	assertSnapshotEqual(t, "read-only keyring (home)", beforeHome, snapshotDir(t, home))
	assertSnapshotEqual(t, "read-only keyring (ring)", beforeRing, snapshotDir(t, ringDir))

	// A missing KEYREF_KEYRING_DIR is never created by read-only lookups.
	missingRing := filepath.Join(base, "missing-ring")
	missingOpts := Options{Home: home, VaultPath: path, LookupEnv: mapLookup(map[string]string{EnvKeyringDir: missingRing})}
	if _, err := OpenReadOnly(missingOpts); !errors.Is(err, ErrKey) {
		t.Fatalf("missing keyring dir = %v, want ErrKey", err)
	}
	if _, err := KeySource(missingOpts, path); !errors.Is(err, ErrKey) {
		t.Fatalf("missing keyring dir source = %v, want ErrKey", err)
	}
	if _, err := os.Stat(missingRing); !os.IsNotExist(err) {
		t.Fatalf("read-only lookup created the missing keyring dir: %v", err)
	}
}

func TestCreateLifecycle(t *testing.T) {
	t.Run("default local path and keyring binding", func(t *testing.T) {
		home := newPrivateDir(t)
		ks := newFakeKeyring()
		opts := Options{Home: home, LookupEnv: noEnv, Keyring: ks}
		vault, loc, err := Create(opts)
		if err != nil {
			t.Fatal(err)
		}
		if loc.Name != LocalName || loc.Path != filepath.Join(home, LocalDBFileName) || loc.Reason != ReasonBuiltinLocal {
			t.Fatalf("location = %+v", loc)
		}
		id := vault.StoreID()
		if err := vault.Close(); err != nil {
			t.Fatal(err)
		}
		if id != mustStoreID(t, loc.Path) {
			t.Fatal("the store id changed on disk")
		}
		fi, err := os.Stat(loc.Path)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("vault mode: %v, %v", fi, err)
		}
		stored, ok := ks.entries[keyringService+"/"+keyringPrefix+id]
		if !ok {
			t.Fatalf("the key was not stored under the store id: %v", ks.entries)
		}
		key, err := base64.StdEncoding.DecodeString(stored)
		if err != nil || len(key) != 32 {
			t.Fatalf("stored key is not 32 bytes: %v", err)
		}
		got, err := Key(opts, loc.Path)
		if err != nil || !bytes.Equal(got, key) {
			t.Fatalf("keyring round trip: %v", err)
		}
		wipeKey(got)
		reopened, err := local.OpenReadOnly(loc.Path, key)
		if err != nil {
			t.Fatalf("the stored key does not open the vault: %v", err)
		}
		if err := reopened.Close(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("environment key is never copied", func(t *testing.T) {
		home := newPrivateDir(t)
		encoded, want := encodedKey(t)
		ks := newFakeKeyring()
		opts := Options{Home: home, LookupEnv: masterLookup(encoded), Keyring: ks}
		vault, loc, err := Create(opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := vault.Close(); err != nil {
			t.Fatal(err)
		}
		if len(ks.entries) != 0 || ks.sets != 0 {
			t.Fatalf("an environment-provided key was copied into the keyring: %v", ks.entries)
		}
		got, err := Key(opts, loc.Path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("the environment key does not open the vault: %v", err)
		}
		wipeKey(got)
	})

	t.Run("environment key never opens the keyring", func(t *testing.T) {
		base := newPrivateDir(t)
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
				home := newPrivateDir(t)
				encoded, want := encodedKey(t)
				opts := Options{
					Home:      home,
					LookupEnv: mapLookup(map[string]string{EnvMaster: encoded, EnvKeyringDir: tc.ring}),
				}
				vault, loc, err := Create(opts)
				if err != nil {
					t.Fatalf("Create with environment key = %v", err)
				}
				if err := vault.Close(); err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(loc.Path); err != nil {
					t.Fatalf("vault file missing: %v", err)
				}
				got, err := Key(opts, loc.Path)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("Key after Create = %x, %v", got, err)
				}
				wipeKey(got)
				if _, err := os.Lstat(tc.ring); err == nil {
					t.Fatalf("Create with environment key touched keyring dir %s", tc.ring)
				}
			})
		}
		if data, err := os.ReadFile(parentFile); err != nil || string(data) != "unchanged" {
			t.Fatalf("keyring parent modified: %q %v", data, err)
		}
	})

	t.Run("malformed environment key fails before creating a file", func(t *testing.T) {
		home := newPrivateDir(t)
		ks := newFakeKeyring()
		opts := Options{Home: home, LookupEnv: masterLookup("not-base64"), Keyring: ks}
		if _, _, err := Create(opts); !errors.Is(err, ErrKey) {
			t.Fatalf("create with malformed key = %v, want ErrKey", err)
		}
		if _, err := os.Stat(filepath.Join(home, LocalDBFileName)); !os.IsNotExist(err) {
			t.Fatalf("a malformed environment key left a vault file behind: %v", err)
		}
		if ks.sets != 0 {
			t.Fatal("keyring was written for a malformed environment key")
		}
	})

	t.Run("keyring write failure rolls back the vault file", func(t *testing.T) {
		home := newPrivateDir(t)
		ks := newFakeKeyring()
		ks.setErr = errors.New("synthetic-keyring-secret-failure")
		opts := Options{Home: home, LookupEnv: noEnv, Keyring: ks}
		_, _, err := Create(opts)
		if !errors.Is(err, ErrKey) {
			t.Fatalf("keyring failure = %v, want ErrKey", err)
		}
		if errors.Is(err, ErrRollbackFailed) {
			t.Fatalf("successful rollback reported ErrRollbackFailed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(home, LocalDBFileName)); !os.IsNotExist(err) {
			t.Fatalf("the vault file survived a failed keyring write: %v", err)
		}
		if strings.Contains(err.Error(), "synthetic-keyring-secret-failure") {
			t.Fatalf("Create printed the keyring cause: %q", err.Error())
		}
	})

	t.Run("keyring open failure rolls back the vault file", func(t *testing.T) {
		home := newPrivateDir(t)
		notDir := filepath.Join(home, "ring-file")
		if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		opts := Options{Home: home, LookupEnv: mapLookup(map[string]string{EnvKeyringDir: notDir})}
		if _, _, err := Create(opts); !errors.Is(err, ErrKey) {
			t.Fatalf("keyring open failure = %v, want ErrKey", err)
		}
		if _, err := os.Stat(filepath.Join(home, LocalDBFileName)); !os.IsNotExist(err) {
			t.Fatalf("the vault file survived a failed keyring open: %v", err)
		}
	})

	t.Run("never overwrites an existing keyring entry", func(t *testing.T) {
		home := newPrivateDir(t)
		ks := newFakeKeyring()
		ks.anyGet = true
		opts := Options{Home: home, LookupEnv: noEnv, Keyring: ks}
		if _, _, err := Create(opts); !errors.Is(err, ErrKeyExists) {
			t.Fatalf("an existing entry was replaced: %v", err)
		}
		if _, err := os.Stat(filepath.Join(home, LocalDBFileName)); !os.IsNotExist(err) {
			t.Fatalf("the vault file survived a refused keyring write: %v", err)
		}
		if len(ks.entries) != 0 || ks.sets != 0 {
			t.Fatalf("the existing entry was touched: %v", ks.entries)
		}
	})

	t.Run("rollback failure is surfaced safely", func(t *testing.T) {
		home := newPrivateDir(t)
		ks := newFakeKeyring()
		ks.setHook = func() {
			// Removing the new vault needs directory write permission.
			_ = os.Chmod(home, 0o500)
		}
		ks.setErr = errors.New("synthetic-keyring-secret-failure")
		t.Cleanup(func() { _ = os.Chmod(home, 0o700) })
		opts := Options{Home: home, LookupEnv: noEnv, Keyring: ks}
		_, _, err := Create(opts)
		if !errors.Is(err, ErrKey) {
			t.Fatalf("rollback failure = %v, want ErrKey", err)
		}
		if !errors.Is(err, ErrRollbackFailed) {
			t.Fatalf("rollback failure = %v, want ErrRollbackFailed", err)
		}
		if !strings.Contains(err.Error(), "rollback") {
			t.Fatalf("rollback failure lacks a rollback note: %q", err.Error())
		}
		if strings.Contains(err.Error(), "synthetic-keyring-secret-failure") {
			t.Fatalf("rollback error printed the keyring cause: %q", err.Error())
		}
		if _, statErr := os.Stat(filepath.Join(home, LocalDBFileName)); statErr != nil {
			t.Fatalf("rollback failure should leave the vault for inspection: %v", statErr)
		}
	})

	t.Run("existing vault file is never overwritten", func(t *testing.T) {
		home := newPrivateDir(t)
		path := filepath.Join(home, LocalDBFileName)
		if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
			t.Fatal(err)
		}
		ks := newFakeKeyring()
		opts := Options{Home: home, LookupEnv: noEnv, Keyring: ks}
		if _, _, err := Create(opts); !errors.Is(err, local.ErrStoreExists) {
			t.Fatalf("existing file = %v, want local.ErrStoreExists", err)
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != "existing" {
			t.Fatalf("existing file was modified: %q %v", data, err)
		}
		if ks.sets != 0 {
			t.Fatal("keyring was written for an existing vault")
		}
	})

	t.Run("explicit path and invalid options", func(t *testing.T) {
		dir := newPrivateDir(t)
		path := filepath.Join(dir, "custom.db")
		ks := newFakeKeyring()
		opts := Options{Home: dir, VaultPath: path, LookupEnv: noEnv, Keyring: ks}
		vault, loc, err := Create(opts)
		if err != nil {
			t.Fatal(err)
		}
		if loc.Name != "" || loc.Path != path || loc.Reason != ReasonExplicitPath {
			t.Fatalf("explicit location = %+v", loc)
		}
		if err := vault.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := CreateAt(opts, Location{Path: "relative.db"}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("relative CreateAt = %v, want ErrInvalidConfig", err)
		}
		if _, _, err := Create(Options{Home: dir, Vault: "local", VaultPath: path, LookupEnv: noEnv}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("conflicting Create options = %v, want ErrInvalidConfig", err)
		}
	})
}

func TestErrorsDoNotLeakSecrets(t *testing.T) {
	home := newPrivateDir(t)
	path := filepath.Join(home, "vault.db")
	key := randomKey(t)
	encoded := base64.StdEncoding.EncodeToString(key)
	createVaultAt(t, path, key)

	// Malformed environment value.
	bad := "synthetic-not-base64-marker" + strings.Repeat("!", 10)
	_, err := Key(Options{Home: home, LookupEnv: masterLookup(bad)}, path)
	if err == nil || strings.Contains(err.Error(), bad) {
		t.Fatalf("Key leaked or accepted the raw environment value: %v", err)
	}

	// Corrupt sources.json content stays out of the message.
	marker := "synthetic-sources-marker"
	writeSources(t, home, `{"default":"local","`+marker+`":`)
	_, err = ResolvePath(Options{Home: home, LookupEnv: noEnv})
	if err == nil || strings.Contains(err.Error(), marker) {
		t.Fatalf("ResolvePath leaked raw JSON: %v", err)
	}
	if err := os.Remove(filepath.Join(home, SourcesFileName)); err != nil {
		t.Fatal(err)
	}

	// Keyring failure cause stays reachable but is not printed.
	ks := newFakeKeyring()
	ks.setErr = errors.New("synthetic-keyring-cause-marker")
	_, _, err = Create(Options{Home: newPrivateDir(t), LookupEnv: noEnv, Keyring: ks})
	if !errors.Is(err, ErrKey) {
		t.Fatalf("keyring failure = %v, want ErrKey", err)
	}
	if strings.Contains(err.Error(), "synthetic-keyring-cause-marker") {
		t.Fatalf("Create printed the keyring cause: %q", err.Error())
	}

	// Wrong-key open never echoes the environment key.
	wrong := base64.StdEncoding.EncodeToString(randomKey(t))
	_, err = OpenReadOnly(Options{Home: home, VaultPath: path, LookupEnv: masterLookup(wrong)})
	if err == nil || strings.Contains(err.Error(), wrong) {
		t.Fatalf("open error leaked the key: %v", err)
	}
	// The valid key is never present in any error either.
	if _, err := Key(Options{Home: home, LookupEnv: masterLookup(encoded), Keyring: newFakeKeyring()}, path); err != nil && strings.Contains(err.Error(), encoded) {
		t.Fatalf("Key error leaked the valid key: %q", err.Error())
	}
}
