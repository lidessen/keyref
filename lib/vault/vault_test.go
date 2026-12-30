package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/localvault"
	keycrypto "github.com/lidessen/keyref/proto/crypto"
	"github.com/lidessen/keyref/proto/remote"
)

type fakeKeyring struct {
	entries map[string]string
	getErr  error
	gets    int
	sets    int
	deletes int
}

func newFakeKeyring() *fakeKeyring { return &fakeKeyring{entries: map[string]string{}} }

func (f *fakeKeyring) Set(service, user, secret string) error {
	f.sets++
	f.entries[service+"\x00"+user] = secret
	return nil
}

func (f *fakeKeyring) Get(service, user string) (string, error) {
	f.gets++
	if f.getErr != nil {
		return "", f.getErr
	}
	v, ok := f.entries[service+"\x00"+user]
	if !ok {
		return "", localvault.ErrKeyringNotFound
	}
	return v, nil
}

func (f *fakeKeyring) Delete(service, user string) error {
	f.deletes++
	delete(f.entries, service+"\x00"+user)
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errHookContext struct {
	context.Context
	beforeErr func()
}

func (c errHookContext) Err() error {
	c.beforeErr()
	return c.Context.Err()
}

func mapLookup(env map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := env[k]
		return v, ok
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

func encodeKey(key []byte) string { return base64.StdEncoding.EncodeToString(key) }

func writeSources(t *testing.T, home string, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(home, localvault.SourcesFileName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeServerConf(t *testing.T, home string, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(home, serverFileName), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func createLocalVault(t *testing.T, path string, key []byte) *local.Store {
	t.Helper()
	s, err := local.Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func putLocalSecret(t *testing.T, s *local.Store, ref, value string) {
	t.Helper()
	if _, err := s.Put(context.Background(), ref, []byte(value), local.PutOptions{
		Description: "test secret",
	}); err != nil {
		t.Fatal(err)
	}
}

func putLocalLogin(t *testing.T, s *local.Store, ref, username, password string) {
	t.Helper()
	u := username
	if _, err := s.Put(context.Background(), ref, []byte(password), local.PutOptions{
		Description: "test login",
		Username:    &u,
		URL:         "https://example.com",
	}); err != nil {
		t.Fatal(err)
	}
}

func validSession(t *testing.T) remote.Session {
	t.Helper()
	return remote.Session{
		Token:    strings.Repeat("ab", 32),
		VaultKey: randomKey(t),
	}
}

func sealRemoteItem(t *testing.T, vaultKey []byte, ref, value string, override func(item *remote.Item, meta *remote.Metadata)) remote.Item {
	t.Helper()
	id := remote.ItemID(vaultKey, ref)
	m := remote.Metadata{
		Ref:         ref,
		Mask:        local.Mask([]byte(value)),
		Size:        len(value),
		Description: "remote test item",
	}
	item := remote.Item{ID: id}
	if override != nil {
		override(&item, &m)
	}
	key := remote.CipherKey(vaultKey)
	defer keycrypto.WipeKey(key)
	rawMeta, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	metaBlob, err := keycrypto.SealBlob(key, remote.ItemAAD(id, "meta"), rawMeta)
	if err != nil {
		t.Fatal(err)
	}
	valBlob, err := keycrypto.SealBlob(key, remote.ItemAAD(id, "value"), []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	item.Metadata = metaBlob
	item.Value = valBlob
	return item
}

func storeRemoteSession(t *testing.T, kr localvault.SecretStore, origin, home string, session remote.Session) {
	t.Helper()
	raw, err := json.Marshal(session)
	if err != nil {
		t.Fatal(err)
	}
	if err := kr.Set(remoteKeyringService, origin+"|"+filepath.Clean(home), string(raw)); err != nil {
		t.Fatal(err)
	}
}

func snapshotDir(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		entry := info.Mode().String()
		if !info.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			entry += ":" + base64.StdEncoding.EncodeToString(data)
		}
		out[rel] = entry
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestResolvePrecedenceAndSync(t *testing.T) {
	home := newPrivateDir(t)
	explicit := filepath.Join(home, "custom.db")
	workDB := filepath.Join(home, "work.db")
	writeSources(t, home, `{
		"default": "remote",
		"sources": {
			"work": {"kind": "local"},
			"alt": {"kind": "local", "path": "`+workDB+`"}
		}
	}`)
	writeServerConf(t, home, "https://Vault.Example.COM/\n")

	// Built-in local default when sources.json has no default.
	emptyHome := newPrivateDir(t)
	loc, err := Resolve(Options{Home: emptyHome, LookupEnv: mapLookup(nil)})
	if err != nil {
		t.Fatalf("default Resolve: %v", err)
	}
	if loc.Kind != KindLocal || loc.Name != "local" || loc.Path != filepath.Join(emptyHome, "local.db") || loc.Reason != ReasonBuiltinLocal {
		t.Fatalf("default loc = %+v", loc)
	}

	// sources.json default (remote).
	loc, err = Resolve(Options{Home: home, LookupEnv: mapLookup(nil)})
	if err != nil {
		t.Fatalf("configured remote Resolve: %v", err)
	}
	if loc.Kind != KindRemote || loc.Name != "remote" || loc.Origin != "https://vault.example.com" || loc.Reason != ReasonConfigured {
		t.Fatalf("configured remote loc = %+v", loc)
	}

	// KEYREF_VAULT overrides sources.json default (named local vault uses <home>/<name>.db).
	loc, err = Resolve(Options{Home: home, LookupEnv: mapLookup(map[string]string{EnvVault: "work"})})
	if err != nil {
		t.Fatalf("env Resolve: %v", err)
	}
	if loc.Kind != KindLocal || loc.Name != "work" || loc.Path != workDB || loc.Reason != ReasonEnv {
		t.Fatalf("env loc = %+v", loc)
	}

	// Options.Vault overrides KEYREF_VAULT.
	loc, err = Resolve(Options{
		Home:      home,
		Vault:     "alt",
		LookupEnv: mapLookup(map[string]string{EnvVault: "sync"}),
	})
	if err != nil {
		t.Fatalf("vault option Resolve: %v", err)
	}
	if loc.Kind != KindLocal || loc.Name != "alt" || loc.Path != workDB || loc.Reason != ReasonVault {
		t.Fatalf("vault option loc = %+v", loc)
	}

	// Options.VaultPath overrides everything (even corrupt sources.json).
	corruptHome := newPrivateDir(t)
	writeSources(t, corruptHome, "{bad json")
	loc, err = Resolve(Options{
		Home:      corruptHome,
		VaultPath: explicit,
		Vault:     "   ", // whitespace is treated as unset, matching localvault
		LookupEnv: mapLookup(map[string]string{EnvVault: "sync"}),
	})
	if err != nil {
		t.Fatalf("explicit path Resolve: %v", err)
	}
	if loc.Kind != KindLocal || loc.Name != "" || loc.Path != explicit || loc.Reason != ReasonExplicitPath {
		t.Fatalf("explicit loc = %+v", loc)
	}

	// Mutual exclusion and relative VaultPath.
	if _, err := Resolve(Options{Home: home, Vault: "local", VaultPath: explicit, LookupEnv: mapLookup(nil)}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("mutually exclusive = %v, want ErrInvalidConfig", err)
	}
	if _, err := Resolve(Options{Home: home, VaultPath: "relative.db", LookupEnv: mapLookup(nil)}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("relative path = %v, want ErrInvalidConfig", err)
	}

	// Unknown vault and corrupt sources.json.
	if _, err := Resolve(Options{Home: home, Vault: "missing", LookupEnv: mapLookup(nil)}); !errors.Is(err, ErrUnknownVault) {
		t.Fatalf("unknown vault = %v, want ErrUnknownVault", err)
	}
	if _, err := Resolve(Options{Home: corruptHome, LookupEnv: mapLookup(nil)}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("corrupt sources.json = %v, want ErrInvalidConfig", err)
	}

	// Sync vault fails explicitly via Vault, KEYREF_VAULT, and sources.json default.
	if _, err := Resolve(Options{Home: home, Vault: "sync", LookupEnv: mapLookup(nil)}); !errors.Is(err, ErrSyncUnsupported) {
		t.Fatalf("sync option = %v, want ErrSyncUnsupported", err)
	}
	if _, err := Resolve(Options{Home: home, LookupEnv: mapLookup(map[string]string{EnvVault: "sync"})}); !errors.Is(err, ErrSyncUnsupported) {
		t.Fatalf("sync env = %v, want ErrSyncUnsupported", err)
	}
	syncDefaultHome := newPrivateDir(t)
	writeSources(t, syncDefaultHome, `{"default":"sync","sources":{}}`)
	if _, err := Resolve(Options{Home: syncDefaultHome, LookupEnv: mapLookup(nil)}); !errors.Is(err, ErrSyncUnsupported) {
		t.Fatalf("sync default = %v, want ErrSyncUnsupported", err)
	}
	st, err := Inspect(context.Background(), Options{Home: syncDefaultHome, LookupEnv: mapLookup(nil)})
	if !errors.Is(err, ErrSyncUnsupported) || st.Kind != KindSync || st.Ready {
		t.Fatalf("sync Inspect = (%+v, %v), want KindSync/ErrSyncUnsupported", st, err)
	}
	if err := Use(context.Background(), Options{Home: syncDefaultHome, LookupEnv: mapLookup(nil)}, "tok", func([]byte) error {
		t.Fatal("callback must not run for sync vault")
		return nil
	}); !errors.Is(err, ErrSyncUnsupported) {
		t.Fatalf("sync Use = %v, want ErrSyncUnsupported", err)
	}
}

func TestOriginPrecedenceAndNormalization(t *testing.T) {
	home := newPrivateDir(t)
	// Default origin when neither KEYREF_SERVER nor server.conf is set.
	loc, err := Resolve(Options{Home: home, Vault: "remote", LookupEnv: mapLookup(nil)})
	if err != nil {
		t.Fatalf("default origin: %v", err)
	}
	if loc.Origin != DefaultOrigin {
		t.Fatalf("origin = %q, want %q", loc.Origin, DefaultOrigin)
	}

	// server.conf overrides default origin.
	writeServerConf(t, home, "  https://CONF.Example.COM:8443/  \n")
	loc, err = Resolve(Options{Home: home, Vault: "remote", LookupEnv: mapLookup(map[string]string{EnvServer: "   "})})
	if err != nil {
		t.Fatalf("server.conf origin: %v", err)
	}
	if loc.Origin != "https://conf.example.com:8443" {
		t.Fatalf("origin = %q, want https://conf.example.com:8443", loc.Origin)
	}

	// KEYREF_SERVER overrides server.conf.
	loc, err = Resolve(Options{Home: home, Vault: "remote", LookupEnv: mapLookup(map[string]string{EnvServer: "http://127.0.0.1:8080/"})})
	if err != nil {
		t.Fatalf("env origin: %v", err)
	}
	if loc.Origin != "http://127.0.0.1:8080" {
		t.Fatalf("origin = %q, want http://127.0.0.1:8080", loc.Origin)
	}

	// Loopback localhost allowed over http.
	loc, err = Resolve(Options{Home: home, Vault: "remote", LookupEnv: mapLookup(map[string]string{EnvServer: "http://localhost:9090"})})
	if err != nil || loc.Origin != "http://localhost:9090" {
		t.Fatalf("localhost origin = (%q, %v)", loc.Origin, err)
	}

	// Invalid / insecure origins fail with fixed message (never echoing userinfo).
	for _, bad := range []string{
		"http://example.com",
		"http://LOCALHOST:8080",
		"https://user:supersecret@example.com",
		"https://example.com/subpath",
		"https://example.com?q=1",
		"https://example.com?",
		"https://example.com#frag",
		"ftp://example.com",
		"://bad",
	} {
		_, err := Resolve(Options{Home: home, Vault: "remote", LookupEnv: mapLookup(map[string]string{EnvServer: bad})})
		if !errors.Is(err, ErrInvalidOrigin) {
			t.Errorf("origin %q: err = %v, want ErrInvalidOrigin", bad, err)
		}
		if strings.Contains(err.Error(), "supersecret") || strings.Contains(err.Error(), "example.com") {
			t.Errorf("origin %q leaked raw input in error %q", bad, err.Error())
		}
	}

	// Unreadable server.conf fails closed with ErrInvalidConfig.
	dirConfHome := newPrivateDir(t)
	if err := os.Mkdir(filepath.Join(dirConfHome, serverFileName), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(Options{Home: dirConfHome, Vault: "remote", LookupEnv: mapLookup(nil)}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("directory server.conf = %v, want ErrInvalidConfig", err)
	}
}

func TestLocalUseSecretLoginFieldsAndNamedVault(t *testing.T) {
	home := newPrivateDir(t)
	key := randomKey(t)
	workDB := filepath.Join(home, "work.db")
	writeSources(t, home, `{"default":"work","sources":{"work":{"kind":"local"}}}`)

	store := createLocalVault(t, workDB, key)
	putLocalSecret(t, store, "api-key", "secret-val-123")
	putLocalLogin(t, store, "gh", "octocat", "hunter2")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	before := snapshotDir(t, home)
	opts := Options{
		Home:      home,
		LookupEnv: mapLookup(map[string]string{EnvMaster: encodeKey(key)}),
	}

	st, err := Inspect(context.Background(), opts)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if !st.Ready || st.Locked || st.Kind != KindLocal || st.Vault != "work" || st.Path != workDB || st.KeySource != EnvMaster {
		t.Fatalf("Inspect = %+v", st)
	}

	// Plain secret ref.
	var captured []byte
	var got string
	if err := Use(context.Background(), opts, "api-key", func(value []byte) error {
		captured = value
		got = string(value)
		return nil
	}); err != nil {
		t.Fatalf("Use secret: %v", err)
	}
	if got != "secret-val-123" {
		t.Fatalf("got %q, want secret-val-123", got)
	}
	for i, b := range captured {
		if b != 0 {
			t.Fatalf("local secret buffer not wiped at index %d", i)
		}
	}

	// Login plain ref returns password; .username and .password return individual fields.
	for _, tc := range []struct {
		ref  string
		want string
	}{
		{"gh", "hunter2"},
		{"gh.username", "octocat"},
		{"gh.password", "hunter2"},
	} {
		var buf []byte
		var val string
		if err := Use(context.Background(), opts, tc.ref, func(v []byte) error {
			buf = v
			val = string(v)
			return nil
		}); err != nil {
			t.Fatalf("Use(%q): %v", tc.ref, err)
		}
		if val != tc.want {
			t.Fatalf("Use(%q) = %q, want %q", tc.ref, val, tc.want)
		}
		for i, b := range buf {
			if b != 0 {
				t.Fatalf("Use(%q) buffer not wiped at index %d", tc.ref, i)
			}
		}
	}

	// Field suffix on non-login item fails with local.ErrNotLogin.
	if err := Use(context.Background(), opts, "api-key.username", func([]byte) error { return nil }); !errors.Is(err, local.ErrNotLogin) {
		t.Fatalf("Use(secret.username) = %v, want local.ErrNotLogin", err)
	}
	// Missing ref fails with local.ErrNotFound.
	if err := Use(context.Background(), opts, "missing", func([]byte) error { return nil }); !errors.Is(err, local.ErrNotFound) {
		t.Fatalf("Use(missing) = %v, want local.ErrNotFound", err)
	}

	// Zero writes anywhere in home.
	after := snapshotDir(t, home)
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("read-only local operations modified home:\nbefore=%v\nafter=%v", before, after)
	}
}

func TestLocalOperationsPinResolvedLocation(t *testing.T) {
	ctx := context.Background()
	home := newPrivateDir(t)
	path := filepath.Join(newPrivateDir(t), "work.db")
	kr := newFakeKeyring()
	store, _, err := localvault.Create(localvault.Options{
		Home: home, VaultPath: path, Keyring: kr, LookupEnv: mapLookup(nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	putLocalSecret(t, store, "tok", "work-value")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	opts := Options{
		Home: home, Keyring: kr,
		LookupEnv: func(name string) (string, bool) {
			if name == EnvVault {
				// Resolve already loaded the registry before checking this override.
				writeSources(t, home, `{"default":"local"}`)
			}
			return "", false
		},
	}
	registry := `{"default":"work","sources":{"work":{"kind":"local","path":` + strconv.Quote(path) + `}}}`

	writeSources(t, home, registry)
	status, err := Inspect(ctx, opts)
	if err != nil || !status.Ready || status.Vault != "work" || status.Path != path || status.KeySource != "keyring" {
		t.Fatalf("Inspect = (%+v, %v)", status, err)
	}

	writeSources(t, home, registry)
	var called bool
	err = Use(ctx, opts, "tok", func(value []byte) error {
		called = true
		if string(value) != "work-value" {
			t.Fatal("Use returned the wrong vault value")
		}
		return nil
	})
	if err != nil || !called {
		t.Fatalf("Use = %v, callback called = %t", err, called)
	}
}

func TestLocalUseLocksBeforeCallback(t *testing.T) {
	home := newPrivateDir(t)
	key := randomKey(t)
	store := createLocalVault(t, filepath.Join(home, "local.db"), key)
	putLocalSecret(t, store, "tok", "secret")
	putLocalLogin(t, store, "gh", "octocat", "secret")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	opts := Options{Home: home, LookupEnv: mapLookup(map[string]string{EnvMaster: encodeKey(key)})}
	lockPath := filepath.Join(home, localvault.LockFileName)
	for _, ref := range []string{"tok", "gh", "gh.username", "gh.password"} {
		t.Run(ref, func(t *testing.T) {
			var checks int
			ctx := errHookContext{context.Background(), func() {
				checks++
				// The first Err check is Use's preflight. The next is during
				// the store read or delivery, after OpenReadOnly has returned.
				if checks == 2 {
					if err := os.WriteFile(lockPath, nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}}
			err := Use(ctx, opts, ref, func([]byte) error {
				t.Fatal("callback must not run after the vault locks")
				return nil
			})
			if !errors.Is(err, ErrVaultLocked) {
				t.Fatalf("Use = %v, want ErrVaultLocked", err)
			}
			if err := os.Remove(lockPath); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRemoteUseLocksDuringRequest(t *testing.T) {
	home := newPrivateDir(t)
	origin := "http://127.0.0.1:8765"
	kr := newFakeKeyring()
	session := validSession(t)
	storeRemoteSession(t, kr, origin, home, session)
	item := sealRemoteItem(t, session.VaultKey, "tok", "secret", nil)
	opts := Options{
		Home: home, Vault: "remote", Keyring: kr,
		LookupEnv: mapLookup(map[string]string{EnvServer: origin}),
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			if err := json.NewEncoder(w).Encode(item); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, localvault.LockFileName), nil, 0600); err != nil {
				t.Fatal(err)
			}
			return w.Result(), nil
		})},
	}
	err := Use(context.Background(), opts, "tok", func([]byte) error {
		t.Fatal("callback must not run after the vault locks")
		return nil
	})
	if !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("Use = %v, want ErrVaultLocked", err)
	}
}

func TestLockedFailClosedLocalAndRemote(t *testing.T) {
	home := newPrivateDir(t)
	key := randomKey(t)
	dbPath := filepath.Join(home, "local.db")
	store := createLocalVault(t, dbPath, key)
	putLocalSecret(t, store, "tok", "top-secret")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	// Dangling symlink counts as locked too.
	if err := os.Symlink(filepath.Join(home, "missing-target"), filepath.Join(home, localvault.LockFileName)); err != nil {
		t.Fatal(err)
	}

	kr := newFakeKeyring()
	origin := "http://127.0.0.1:8765"
	sess := validSession(t)
	storeRemoteSession(t, kr, origin, home, sess)
	var hits atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hits.Add(1)
		return nil, errors.New("should not be called when locked")
	})}

	// Local locked: Inspect reports Locked=true/Ready=false without touching keyring; Use fails closed.
	localOpts := Options{
		Home:      home,
		Vault:     "local",
		Keyring:   kr,
		LookupEnv: mapLookup(map[string]string{EnvMaster: "invalid-env-key"}),
	}
	st, err := Inspect(context.Background(), localOpts)
	if err != nil {
		t.Fatalf("locked local Inspect err = %v", err)
	}
	if !st.Locked || st.Ready || st.Error != ErrVaultLocked.Error() {
		t.Fatalf("locked local Inspect = %+v", st)
	}
	if err := Use(context.Background(), localOpts, "tok", func([]byte) error {
		t.Fatal("callback must not run when locked")
		return nil
	}); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("locked local Use = %v, want ErrVaultLocked", err)
	}

	// Remote locked: Inspect and Use fail closed without keyring or HTTP access.
	remoteOpts := Options{
		Home:       home,
		Vault:      "remote",
		Keyring:    kr,
		HTTPClient: client,
		LookupEnv:  mapLookup(map[string]string{EnvServer: origin}),
	}
	st, err = Inspect(context.Background(), remoteOpts)
	if err != nil {
		t.Fatalf("locked remote Inspect err = %v", err)
	}
	if !st.Locked || st.Ready || st.Error != ErrVaultLocked.Error() {
		t.Fatalf("locked remote Inspect = %+v", st)
	}
	if err := Use(context.Background(), remoteOpts, "tok", func([]byte) error {
		t.Fatal("callback must not run when locked")
		return nil
	}); !errors.Is(err, ErrVaultLocked) {
		t.Fatalf("locked remote Use = %v, want ErrVaultLocked", err)
	}
	if kr.gets != 0 || hits.Load() != 0 {
		t.Fatalf("locked vault accessed keyring (%d) or HTTP (%d)", kr.gets, hits.Load())
	}
}

func TestRemoteUseAndInspectSuccess(t *testing.T) {
	home := newPrivateDir(t)
	// Intentionally pass non-clean home path to confirm filepath.Clean slot alignment.
	dirtyHome := home + string(os.PathSeparator) + "."
	origin := "http://127.0.0.1:8765"
	sess := validSession(t)
	kr := newFakeKeyring()
	storeRemoteSession(t, kr, origin, home, sess)

	item := sealRemoteItem(t, sess.VaultKey, "openai-prod", "sk-test-value", nil)
	exp := time.Now().UTC().Add(time.Hour).Truncate(time.Second)

	var seenAuth string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		seenAuth = r.Header.Get("Authorization")
		w := httptest.NewRecorder()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == remote.Path+"session":
			_ = json.NewEncoder(w).Encode(remote.SessionInfo{ExpiresAt: exp.UnixMilli()})
		case r.Method == http.MethodGet && r.URL.Path == remote.Path+"items/"+item.ID:
			_ = json.NewEncoder(w).Encode(item)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
		return w.Result(), nil
	})}

	opts := Options{
		Home:       dirtyHome,
		Vault:      "remote",
		Keyring:    kr,
		HTTPClient: client,
		LookupEnv:  mapLookup(map[string]string{EnvServer: "http://127.0.0.1:8765/"}),
	}

	st, err := Inspect(context.Background(), opts)
	if err != nil {
		t.Fatalf("remote Inspect err = %v", err)
	}
	if !st.Ready || st.Locked || st.Kind != KindRemote || st.Origin != origin || st.Session != "active" || !st.ExpiresAt.Equal(exp) {
		t.Fatalf("remote Inspect = %+v", st)
	}
	if seenAuth != "Bearer "+sess.Token {
		t.Fatalf("unexpected Authorization header")
	}

	// Ensure status JSON never leaks token or vault key.
	rawStatus, _ := json.Marshal(st)
	if bytes.Contains(rawStatus, []byte(sess.Token)) || bytes.Contains(rawStatus, []byte(encodeKey(sess.VaultKey))) {
		t.Fatal("Inspect status leaked remote credentials")
	}

	var buf []byte
	var got string
	if err := Use(context.Background(), opts, "openai-prod", func(v []byte) error {
		buf = v
		got = string(v)
		return nil
	}); err != nil {
		t.Fatalf("remote Use err = %v", err)
	}
	if got != "sk-test-value" {
		t.Fatalf("remote Use = %q, want sk-test-value", got)
	}
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("remote value buffer not wiped at index %d", i)
		}
	}

	// Field suffixes and invalid refs are rejected before hitting the network or keyring.
	beforeGets := kr.gets
	for _, badRef := range []string{"", "login.username", "login.password", "BAD", "sms:0123456789abcdef0123456789abcdef"} {
		if err := Use(context.Background(), opts, badRef, func([]byte) error { return nil }); !errors.Is(err, local.ErrInvalidRef) {
			t.Errorf("remote Use(%q) = %v, want local.ErrInvalidRef", badRef, err)
		}
	}
	if kr.gets != beforeGets {
		t.Fatal("invalid remote ref touched keyring")
	}

	// Missing item returns local.ErrNotFound.
	if err := Use(context.Background(), opts, "does-not-exist", func([]byte) error { return nil }); !errors.Is(err, local.ErrNotFound) {
		t.Fatalf("remote Use(missing) = %v, want local.ErrNotFound", err)
	}

	// Ensure keyring was never mutated.
	if kr.sets != 1 || kr.deletes != 0 {
		t.Fatalf("remote read mutated keyring: sets=%d deletes=%d", kr.sets, kr.deletes)
	}
}

func TestRemoteSessionStatesAndExpiry(t *testing.T) {
	home := newPrivateDir(t)
	origin := "http://127.0.0.1:8765"
	optsFor := func(kr localvault.SecretStore, client *http.Client) Options {
		return Options{
			Home:       home,
			Vault:      "remote",
			Keyring:    kr,
			HTTPClient: client,
			LookupEnv:  mapLookup(map[string]string{EnvServer: origin}),
		}
	}

	// Missing session: no HTTP call.
	kr := newFakeKeyring()
	var hits atomic.Int32
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		hits.Add(1)
		return nil, errors.New("unexpected")
	})}
	st, err := Inspect(context.Background(), optsFor(kr, client))
	if err != nil || st.Ready || st.Session != "not_signed_in" {
		t.Fatalf("missing session Inspect = (%+v, %v)", st, err)
	}
	if err := Use(context.Background(), optsFor(kr, client), "tok", func([]byte) error { return nil }); !errors.Is(err, ErrRemoteNotSignedIn) {
		t.Fatalf("missing session Use = %v, want ErrRemoteNotSignedIn", err)
	}
	if hits.Load() != 0 {
		t.Fatal("missing session contacted network")
	}

	// Invalid session JSON / bad token / wrong key length.
	for _, raw := range []string{
		"{",
		`{"token":"short","vault_key":"` + encodeKey(make([]byte, 32)) + `"}`,
		`{"token":"` + strings.Repeat("ab", 32) + `","vault_key":"` + encodeKey(make([]byte, 16)) + `"}`,
	} {
		krBad := newFakeKeyring()
		_ = krBad.Set(remoteKeyringService, origin+"|"+filepath.Clean(home), raw)
		st, err := Inspect(context.Background(), optsFor(krBad, client))
		if err != nil || st.Ready || st.Session != "invalid" {
			t.Fatalf("invalid session %q Inspect = (%+v, %v)", raw, st, err)
		}
		if err := Use(context.Background(), optsFor(krBad, client), "tok", func([]byte) error { return nil }); !errors.Is(err, ErrRemoteSessionInvalid) {
			t.Fatalf("invalid session %q Use = %v, want ErrRemoteSessionInvalid", raw, err)
		}
	}

	// Keyring backend error.
	krErr := newFakeKeyring()
	krErr.getErr = errors.New("dbus secret LEAK")
	st, err = Inspect(context.Background(), optsFor(krErr, client))
	if err != nil || st.Ready || st.Session != "unavailable" || strings.Contains(st.Error, "LEAK") {
		t.Fatalf("keyring error Inspect = (%+v, %v)", st, err)
	}
	if err := Use(context.Background(), optsFor(krErr, client), "tok", func([]byte) error { return nil }); !errors.Is(err, ErrKeyringUnavailable) || strings.Contains(err.Error(), "LEAK") {
		t.Fatalf("keyring error Use = %v", err)
	}

	// Valid keyring session, expired on server (401).
	sess := validSession(t)
	krValid := newFakeKeyring()
	storeRemoteSession(t, krValid, origin, home, sess)
	client401 := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"sensitive-backend-detail"}`)
		return w.Result(), nil
	})}
	st, err = Inspect(context.Background(), optsFor(krValid, client401))
	if err != nil || st.Ready || st.Session != "expired" || strings.Contains(st.Error, "sensitive") {
		t.Fatalf("401 Inspect = (%+v, %v)", st, err)
	}
	if err := Use(context.Background(), optsFor(krValid, client401), "tok", func([]byte) error { return nil }); !errors.Is(err, ErrRemoteSessionExpired) {
		t.Fatalf("401 Use = %v, want ErrRemoteSessionExpired", err)
	}

	// Valid keyring session, server returns 200 with past ExpiresAt or zero.
	for _, expMs := range []int64{0, 1} {
		clientPast := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			_ = json.NewEncoder(w).Encode(remote.SessionInfo{ExpiresAt: expMs})
			return w.Result(), nil
		})}
		st, err = Inspect(context.Background(), optsFor(krValid, clientPast))
		if err != nil || !st.Ready || st.Session != "active" || !st.ExpiresAt.Equal(time.UnixMilli(expMs)) {
			t.Fatalf("past expires (%d) Inspect = (%+v, %v)", expMs, st, err)
		}
	}

	// Unreachable server.
	clientDown := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("dial tcp 1.2.3.4: secret-detail")
	})}
	st, err = Inspect(context.Background(), optsFor(krValid, clientDown))
	if err != nil || st.Ready || st.Session != "unreachable" || strings.Contains(st.Error, "secret-detail") {
		t.Fatalf("unreachable Inspect = (%+v, %v)", st, err)
	}
	if err := Use(context.Background(), optsFor(krValid, clientDown), "tok", func([]byte) error { return nil }); !errors.Is(err, ErrRemoteUnreachable) || strings.Contains(err.Error(), "secret-detail") {
		t.Fatalf("unreachable Use = %v", err)
	}
}

func TestRemoteDisablesRedirectsAndRedactsErrors(t *testing.T) {
	home := newPrivateDir(t)
	origin := "http://127.0.0.1:8765"
	sess := validSession(t)
	kr := newFakeKeyring()
	storeRemoteSession(t, kr, origin, home, sess)

	var targetHit atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	// Caller passes a custom client that WOULD follow redirects; lib/vault must override it.
	callerClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return nil },
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			w.Header().Set("Location", target.URL)
			w.WriteHeader(http.StatusFound)
			_, _ = io.WriteString(w, `{"error":"must-not-echo"}`)
			return w.Result(), nil
		}),
	}
	opts := Options{
		Home:       home,
		Vault:      "remote",
		Keyring:    kr,
		HTTPClient: callerClient,
		LookupEnv:  mapLookup(map[string]string{EnvServer: origin}),
	}
	err := Use(context.Background(), opts, "tok", func([]byte) error { return nil })
	if !errors.Is(err, ErrRemoteFailed) || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("redirect Use = %v, want ErrRemoteFailed (HTTP 302)", err)
	}
	if strings.Contains(err.Error(), "must-not-echo") || targetHit.Load() {
		t.Fatalf("redirect leaked or followed: err=%v targetHit=%v", err, targetHit.Load())
	}
	// Caller's client must not be mutated.
	if err := callerClient.CheckRedirect(nil, nil); err != nil {
		t.Fatalf("caller HTTPClient.CheckRedirect was mutated: %v", err)
	}
}

func TestRemoteItemValidation(t *testing.T) {
	home := newPrivateDir(t)
	origin := "http://127.0.0.1:8765"
	sess := validSession(t)
	kr := newFakeKeyring()
	storeRemoteSession(t, kr, origin, home, sess)

	const ref = "api-key"
	expectedID := remote.ItemID(sess.VaultKey, ref)

	cases := []struct {
		name string
		item func() remote.Item
	}{
		{
			name: "mismatched item id",
			item: func() remote.Item {
				it := sealRemoteItem(t, sess.VaultKey, ref, "val", nil)
				it.ID = strings.Repeat("00", 32)
				return it
			},
		},
		{
			name: "mismatched ref in metadata",
			item: func() remote.Item {
				return sealRemoteItem(t, sess.VaultKey, ref, "val", func(_ *remote.Item, m *remote.Metadata) {
					m.Ref = "other-ref"
				})
			},
		},
		{
			name: "mismatched size in metadata",
			item: func() remote.Item {
				return sealRemoteItem(t, sess.VaultKey, ref, "val", func(_ *remote.Item, m *remote.Metadata) {
					m.Size = 99
				})
			},
		},
		{
			name: "tampered value ciphertext",
			item: func() remote.Item {
				it := sealRemoteItem(t, sess.VaultKey, ref, "val", nil)
				it.Value[len(it.Value)-1] ^= 0xff
				return it
			},
		},
		{
			name: "tampered metadata ciphertext",
			item: func() remote.Item {
				it := sealRemoteItem(t, sess.VaultKey, ref, "val", nil)
				it.Metadata[len(it.Metadata)-1] ^= 0xff
				return it
			},
		},
		{
			name: "swapped meta and value blobs",
			item: func() remote.Item {
				it := sealRemoteItem(t, sess.VaultKey, ref, "val", nil)
				it.Metadata, it.Value = it.Value, it.Metadata
				return it
			},
		},
		{
			name: "empty value blob",
			item: func() remote.Item {
				return sealRemoteItem(t, sess.VaultKey, ref, "", nil)
			},
		},
		{
			name: "oversized value blob",
			item: func() remote.Item {
				it := sealRemoteItem(t, sess.VaultKey, ref, "val", nil)
				it.Value = make([]byte, remote.MaxSecret+aesGCMOverhead+1)
				return it
			},
		},
		{
			name: "oversized metadata blob",
			item: func() remote.Item {
				it := sealRemoteItem(t, sess.VaultKey, ref, "val", nil)
				it.Metadata = make([]byte, remote.MaxMetadata+aesGCMOverhead+1)
				return it
			},
		},
		{
			name: "wrong vault key",
			item: func() remote.Item {
				otherKey := randomKey(t)
				it := sealRemoteItem(t, otherKey, ref, "val", nil)
				it.ID = expectedID
				return it
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			it := tc.item()
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != remote.Path+"items/"+expectedID {
					t.Fatalf("unexpected path %q", r.URL.Path)
				}
				w := httptest.NewRecorder()
				_ = json.NewEncoder(w).Encode(it)
				return w.Result(), nil
			})}
			opts := Options{
				Home:       home,
				Vault:      "remote",
				Keyring:    kr,
				HTTPClient: client,
				LookupEnv:  mapLookup(map[string]string{EnvServer: origin}),
			}
			err := Use(context.Background(), opts, ref, func([]byte) error {
				t.Fatal("callback must not run for invalid remote item")
				return nil
			})
			if !errors.Is(err, ErrRemoteInvalidItem) {
				t.Fatalf("err = %v, want ErrRemoteInvalidItem", err)
			}
		})
	}
}

func TestReadOnlyMissingHomeAndKeyring(t *testing.T) {
	base := t.TempDir()
	missingHome := filepath.Join(base, "no-such-home")
	missingRing := filepath.Join(base, "no-such-ring")

	// Local inspect against missing home creates nothing.
	opts := Options{
		Home: missingHome,
		LookupEnv: mapLookup(map[string]string{
			EnvKeyringDir: missingRing,
		}),
	}
	st, err := Inspect(context.Background(), opts)
	if err != nil {
		t.Fatalf("missing home local Inspect err = %v", err)
	}
	if st.Ready || st.Locked || st.Kind != KindLocal || st.Error != local.ErrStoreNotFound.Error() {
		t.Fatalf("missing home local Inspect = %+v", st)
	}

	// Remote inspect against missing home and keyring creates nothing.
	opts.Vault = "remote"
	st, err = Inspect(context.Background(), opts)
	if err != nil {
		t.Fatalf("missing home remote Inspect err = %v", err)
	}
	if st.Ready || st.Locked || st.Kind != KindRemote || st.Session != "not_signed_in" {
		t.Fatalf("missing home remote Inspect = %+v", st)
	}
	if _, err := os.Stat(missingHome); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Inspect created missing home: %v", err)
	}
	if _, err := os.Stat(missingRing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Inspect created missing keyring dir: %v", err)
	}
}

func TestInspectLocalDiagnostics(t *testing.T) {
	home := newPrivateDir(t)
	key := randomKey(t)
	wrongKey := randomKey(t)
	dbPath := filepath.Join(home, "local.db")
	store := createLocalVault(t, dbPath, key)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// Malformed env key.
	st, err := Inspect(context.Background(), Options{
		Home:      home,
		LookupEnv: mapLookup(map[string]string{EnvMaster: "not-a-key"}),
	})
	if err != nil || st.Ready || !strings.Contains(st.Error, EnvMaster) {
		t.Fatalf("malformed env key Inspect = (%+v, %v)", st, err)
	}
	if strings.Contains(st.Error, "not-a-key") {
		t.Fatalf("malformed env key leaked raw value: %q", st.Error)
	}

	// Wrong env key.
	st, err = Inspect(context.Background(), Options{
		Home:      home,
		LookupEnv: mapLookup(map[string]string{EnvMaster: encodeKey(wrongKey)}),
	})
	if err != nil || st.Ready || st.KeySource != EnvMaster || st.Error != local.ErrInvalidKey.Error() {
		t.Fatalf("wrong env key Inspect = (%+v, %v)", st, err)
	}
}

func TestUseNilCallbackAndCanceledContext(t *testing.T) {
	home := newPrivateDir(t)
	if err := Use(context.Background(), Options{Home: home}, "tok", nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("nil callback = %v, want ErrInvalidConfig", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Use(ctx, Options{Home: home}, "tok", func([]byte) error {
		t.Fatal("callback must not run when context is canceled")
		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context = %v, want context.Canceled", err)
	}
}

func TestPackageBoundaryNoCLIOrTTY(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	for _, dep := range strings.Fields(string(out)) {
		if strings.Contains(dep, "github.com/lidessen/keyref/cli") {
			t.Errorf("lib/vault depends on forbidden package %q", dep)
		}
	}
	for _, name := range []string{"vault.go", "remote.go"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "//") {
				continue
			}
			if strings.Contains(line, "/dev/tty") {
				t.Errorf("%s:%d must not reference /dev/tty", name, i+1)
			}
		}
	}
}
