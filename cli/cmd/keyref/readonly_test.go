package main

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lidessen/keyref/cli/internal/cache"
	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/device"
	"github.com/lidessen/keyref/cli/internal/keyring"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/local"
	keycrypto "github.com/lidessen/keyref/proto/crypto"
	"github.com/lidessen/keyref/proto/remote"
)

type fsSnapshot struct {
	exists bool
	files  map[string]fileSnap
}

type fileSnap struct {
	mode  os.FileMode
	mtime time.Time
	sum   string
	isDir bool
}

func snapshotDir(t *testing.T, root string) fsSnapshot {
	t.Helper()
	info, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return fsSnapshot{exists: false, files: map[string]fileSnap{}}
	}
	if err != nil {
		t.Fatal(err)
	}
	snap := fsSnapshot{exists: true, files: map[string]fileSnap{}}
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

func assertSnapshotEqual(t *testing.T, label string, before, after fsSnapshot) {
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
			t.Fatalf("%s: missing path %q after command", label, k)
		}
		if bv.isDir != av.isDir || bv.mode != av.mode || !bv.mtime.Equal(av.mtime) || bv.sum != av.sum {
			t.Fatalf("%s: path %q changed:\n  before: %+v\n  after:  %+v", label, k, bv, av)
		}
	}
}

func runCLICapture(t *testing.T, fn func() int) (int, string, string) {
	t.Helper()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	var code int
	func() {
		defer recoverFatal(&code)
		code = fn()
	}()
	_ = outW.Close()
	_ = errW.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	outB, _ := io.ReadAll(outR)
	errB, _ := io.ReadAll(errR)
	_ = outR.Close()
	_ = errR.Close()
	return code, string(outB), string(errB)
}

func TestEmptyKeyrefHomeReadOnlyInvariance(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "empty-home")
	ring := filepath.Join(base, "empty-ring")
	t.Setenv(config.EnvHome, home)
	t.Setenv(config.EnvServer, "")
	t.Setenv(source.EnvVault, "")
	t.Setenv("KEYREF_KEYRING_DIR", ring)
	t.Setenv("KEYREF_LOCAL_MASTER", "")

	cases := []struct {
		name string
		run  func() int
	}{
		{"list", func() int { return dispatch("list", nil) }},
		{"get", func() int { return dispatch("get", []string{"sample"}) }},
		{"status", func() int { return dispatch("status", nil) }},
		{"status --vault remote", func() int { return dispatch("status", []string{"--vault", "remote"}) }},
		{"doctor", func() int { return dispatch("doctor", []string{"--json"}) }},
		{"doctor --vault remote", func() int { return dispatch("doctor", []string{"--vault", "remote", "--json"}) }},
		{"source list", func() int { return dispatch("source", []string{"list"}) }},
		{"source default", func() int { return dispatch("source", []string{"default"}) }},
		{"server query", func() int { return dispatch("server", nil) }},
		{"exec --dry-run", func() int { return dispatch("exec", []string{"--dry-run", "--env", "K=sample", "--", "/bin/true"}) }},
		{"ssh --dry-run", func() int { return dispatch("ssh", []string{"--dry-run", "prod"}) }},
		{"push --dry-run", func() int { return dispatch("push", []string{"--dry-run", "--all"}) }},
		{"pull --dry-run", func() int { return dispatch("pull", []string{"--dry-run", "--all"}) }},
		{"mcp list/get local", func() int {
			p, err := config.Locate()
			if err != nil {
				return 1
			}
			spec, err := source.Resolve(p, "")
			if err != nil {
				return 1
			}
			var out bytes.Buffer
			in := strings.NewReader(
				`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list","arguments":{}}}` + "\n" +
					`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get","arguments":{"ref":"sample"}}}` + "\n",
			)
			serveMCP(in, &out, p, spec)
			return 0
		}},
		{"mcp list/get sync", func() int {
			p, err := config.Locate()
			if err != nil {
				return 1
			}
			spec, err := source.Resolve(p, source.SyncName)
			if err != nil {
				return 1
			}
			var out bytes.Buffer
			in := strings.NewReader(
				`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list","arguments":{}}}` + "\n" +
					`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get","arguments":{"ref":"sample"}}}` + "\n",
			)
			serveMCP(in, &out, p, spec)
			return 0
		}},
	}

	// Run against a nonexistent KEYREF_HOME and an existing empty KEYREF_HOME.
	for _, createHome := range []bool{false, true} {
		label := "nonexistent"
		if createHome {
			label = "existing-empty-0755"
			if err := os.Mkdir(home, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		t.Run(label, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					beforeHome := snapshotDir(t, home)
					beforeRing := snapshotDir(t, ring)
					_, _, _ = runCLICapture(t, tc.run)
					afterHome := snapshotDir(t, home)
					afterRing := snapshotDir(t, ring)
					assertSnapshotEqual(t, tc.name+" (home)", beforeHome, afterHome)
					assertSnapshotEqual(t, tc.name+" (ring)", beforeRing, afterRing)
				})
			}
		})
	}
}

func TestLegacyV1AllowCommandsCLICommandsStayUnchanged(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ring := filepath.Join(dir, "ring")
	t.Setenv(config.EnvHome, dir)
	t.Setenv(config.EnvServer, "")
	t.Setenv(source.EnvVault, "")
	t.Setenv("KEYREF_KEYRING_DIR", ring)
	key := bytes.Repeat([]byte{9}, 32)
	t.Setenv("KEYREF_LOCAL_MASTER", base64.StdEncoding.EncodeToString(key))

	dbPath := filepath.Join(dir, "local.db")
	s, err := local.Create(dbPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(context.Background(), "legacy", []byte("synthetic-secret-value"), local.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	storeID := s.StoreID()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Downgrade DB to v1 with legacy allowCommands in encrypted meta.
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var rowID string
	if err := db.QueryRow("SELECT id FROM entries").Scan(&rowID); err != nil {
		db.Close()
		t.Fatal(err)
	}
	metaKey, err := hkdf.Key(sha256.New, key, []byte(storeID), "keyref-local-meta-v1", 32)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	aad, err := keycrypto.MetaAAD(storeID, rowID)
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	oldMeta, err := keycrypto.SealBlob(metaKey, aad, []byte(`{"v":1,"ref":"legacy","description":"old","bytes":22,"masked":"****alue","policy":{"allowCommands":["neowind"],"allowedHosts":["example.com"],"allowArgv":true}}`))
	if err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec("UPDATE entries SET meta=? WHERE id=?", oldMeta, rowID); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA user_version=1"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	past := time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)
	if err := os.Chtimes(dbPath, past, past); err != nil {
		t.Fatal(err)
	}
	before := snapshotDir(t, dir)

	for _, tc := range []struct {
		name    string
		args    []string
		wantOut string
	}{
		{"list", []string{"list", "--format", "json"}, `"neowind"`},
		{"get", []string{"get", "legacy", "--format", "json"}, `"neowind"`},
		{"doctor", []string{"doctor", "--json"}, `"key_available":true`},
		{"exec --dry-run", []string{"exec", "--dry-run", "--env", "K=legacy", "--", "/usr/bin/true"}, "command policy: allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, stderr := runCLICapture(t, func() int { return dispatch(tc.args[0], tc.args[1:]) })
			if code != 0 {
				t.Fatalf("%s exited %d; stderr=%q", tc.name, code, stderr)
			}
			if !strings.Contains(out, tc.wantOut) {
				t.Fatalf("%s output %q missing %q", tc.name, out, tc.wantOut)
			}
			assertSnapshotEqual(t, tc.name, before, snapshotDir(t, dir))
		})
	}
}

func TestLegacyPreMetaVaultCLICommandsStayUnchanged(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ring := filepath.Join(dir, "ring")
	t.Setenv(config.EnvHome, dir)
	t.Setenv(config.EnvServer, "")
	t.Setenv(source.EnvVault, "")
	t.Setenv("KEYREF_KEYRING_DIR", ring)
	key := bytes.Repeat([]byte{5}, 32)
	t.Setenv("KEYREF_LOCAL_MASTER", base64.StdEncoding.EncodeToString(key))

	dbPath := filepath.Join(dir, "local.db")
	s, err := local.Create(dbPath, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(context.Background(), "legacy", []byte("synthetic-secret-value"), local.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// Strip the meta column and reset user_version=0 to simulate a pre-meta vault.
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("ALTER TABLE entries DROP COLUMN meta; PRAGMA user_version=0;"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	past := time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)
	if err := os.Chtimes(dbPath, past, past); err != nil {
		t.Fatal(err)
	}
	before := snapshotDir(t, dir)

	for _, tc := range []struct {
		name     string
		args     []string
		wantCode int
		wantOut  string
	}{
		{"list", []string{"list", "--format", "json"}, 0, "[]"},
		{"get", []string{"get", "legacy", "--format", "json"}, 0, `"masked": "***"`},
		{"status", []string{"status"}, 0, "key: KEYREF_LOCAL_MASTER"},
		{"doctor", []string{"doctor", "--json"}, 0, `"key_available":true`},
		{"exec --dry-run", []string{"exec", "--dry-run", "--env", "K=legacy", "--", "/usr/bin/true"}, 0, "command policy: allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, stderr := runCLICapture(t, func() int { return dispatch(tc.args[0], tc.args[1:]) })
			if code != tc.wantCode {
				t.Fatalf("%s exited %d, want %d; stderr=%q", tc.name, code, tc.wantCode, stderr)
			}
			if !strings.Contains(out, tc.wantOut) {
				t.Fatalf("%s output %q missing %q", tc.name, out, tc.wantOut)
			}
			after := snapshotDir(t, dir)
			assertSnapshotEqual(t, tc.name, before, after)
		})
	}
}

func TestUnpairedAndCorruptCacheHandling(t *testing.T) {
	dir := t.TempDir()
	ring := filepath.Join(dir, "ring")
	t.Setenv(config.EnvHome, dir)
	t.Setenv(config.EnvServer, "")
	t.Setenv(source.EnvVault, "")
	t.Setenv("KEYREF_KEYRING_DIR", ring)

	// Corrupt cache must fail explicitly on read-only commands and never fall back to local.
	cachePath := filepath.Join(dir, "cache.sqlite")
	if err := os.WriteFile(cachePath, []byte("not-a-valid-sqlite-database"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshotDir(t, dir)
	for _, tc := range [][]string{
		{"list"},
		{"get", "sample"},
		{"status"},
		{"source", "list"},
		{"source", "default"},
	} {
		code, _, stderr := runCLICapture(t, func() int { return dispatch(tc[0], tc[1:]) })
		if code == 0 {
			t.Fatalf("%v succeeded on corrupt cache; expected explicit error", tc)
		}
		if stderr == "" {
			t.Fatalf("%v returned no diagnostic on corrupt cache", tc)
		}
		after := snapshotDir(t, dir)
		assertSnapshotEqual(t, strings.Join(tc, " "), before, after)
	}
}

func TestSetWriteProtectionAndSavedDefaultNoScan(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ring := filepath.Join(dir, "ring")
	t.Setenv(config.EnvHome, dir)
	t.Setenv(config.EnvServer, "http://127.0.0.1:1")
	t.Setenv(source.EnvVault, "")
	t.Setenv("KEYREF_KEYRING_DIR", ring)
	key := bytes.Repeat([]byte{3}, 32)
	t.Setenv("KEYREF_LOCAL_MASTER", base64.StdEncoding.EncodeToString(key))

	p, err := config.Locate()
	if err != nil {
		t.Fatal(err)
	}
	// Create two writable local vaults WITHOUT a saved default.
	if _, err := source.Add(p, "work", filepath.Join(dir, "work.db")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"local", "work"} {
		if code, _, stderr := runCLICapture(t, func() int { return dispatch("init", []string{"--vault", name}) }); code != 0 {
			t.Fatalf("init %s failed: %s", name, stderr)
		}
	}
	// Put a corrupt remote keyring entry: with no saved default, set fails on multi-writable;
	// KEYREF_SOURCE must NOT bypass this refusal.
	t.Setenv("KEYREF_SOURCE", "local")
	if _, _, err := writableSource(p, ""); err == nil || !strings.Contains(err.Error(), "multiple writable sources") {
		t.Fatalf("writableSource with no saved default and KEYREF_SOURCE=local = %v, want multiple writable error", err)
	}
	t.Setenv("KEYREF_SOURCE", "")

	// Save default = local and plant a corrupt remote session + unreachable server.
	// writableSource must select local directly without loading remote or scanning other vaults.
	if err := source.SetDefault(p, source.LocalName); err != nil {
		t.Fatal(err)
	}
	ks, err := keyring.NewDirStore(ring)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Set(remoteKeyringService, "http://127.0.0.1:1|"+dir, "{broken-json"); err != nil {
		t.Fatal(err)
	}
	spec, client, err := writableSource(p, "")
	if err != nil || client != nil || spec.Name != source.LocalName {
		t.Fatalf("writableSource with saved default local = (%+v, %v, %v), want (local, nil, nil)", spec, client, err)
	}
}

func TestDoctorKeyringDirSourceForLocalAndRemote(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ring := filepath.Join(dir, "ring")
	t.Setenv(config.EnvHome, dir)
	t.Setenv(config.EnvServer, "https://keys.example.com")
	t.Setenv(source.EnvVault, "")
	t.Setenv("KEYREF_KEYRING_DIR", ring)
	t.Setenv("KEYREF_LOCAL_MASTER", "")
	// Unset KEYREF_LOCAL_MASTER cleanly so doctor inspects keyring/KEYREF_KEYRING_DIR.
	_ = os.Unsetenv("KEYREF_LOCAL_MASTER")

	key := bytes.Repeat([]byte{11}, 32)
	dbPath := filepath.Join(dir, "local.db")
	vault, err := local.Create(dbPath, key)
	if err != nil {
		t.Fatal(err)
	}
	storeID := vault.StoreID()
	if err := vault.Close(); err != nil {
		t.Fatal(err)
	}
	ks, err := keyring.NewDirStore(ring)
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Set("keyref", "local-master-"+storeID, base64.StdEncoding.EncodeToString(key)); err != nil {
		t.Fatal(err)
	}
	sess, err := json.Marshal(remote.Session{Token: strings.Repeat("cd", 32), VaultKey: bytes.Repeat([]byte{12}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if err := ks.Set(remoteKeyringService, "https://keys.example.com|"+dir, string(sess)); err != nil {
		t.Fatal(err)
	}

	p, err := config.Locate()
	if err != nil {
		t.Fatal(err)
	}
	for _, vaultName := range []string{"local", "remote"} {
		report, err := inspectDoctor(p, vaultName)
		if err != nil {
			t.Fatalf("inspectDoctor(%s): %v", vaultName, err)
		}
		if report.KeySource != "KEYREF_KEYRING_DIR" {
			t.Fatalf("doctor %s key_source = %q, want KEYREF_KEYRING_DIR", vaultName, report.KeySource)
		}
		if report.KeyAvailable == nil || !*report.KeyAvailable {
			t.Fatalf("doctor %s key_available = %v, want true", vaultName, report.KeyAvailable)
		}
	}
}

func TestMCPSyncMissingIdentityDoesNotCreateKeyring(t *testing.T) {
	dir := mcpPairedEnv(t)
	ringDir := os.Getenv("KEYREF_KEYRING_DIR")
	p, err := config.Locate()
	if err != nil {
		t.Fatal(err)
	}
	spec, err := source.Resolve(p, source.SyncName)
	if err != nil {
		t.Fatal(err)
	}
	srv := &mcpServer{p: p, spec: spec}
	defer srv.close()
	before := snapshotDir(t, dir)
	resp, _ := mcpRoundTrip(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list","arguments":{}}}`)
	text := mcpText(t, resp)
	if !strings.Contains(text, "exit_code: 1") {
		t.Fatalf("expected error result on missing identity: %q", text)
	}
	if _, err := os.Stat(ringDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("MCP sync list created keyring directory: %v", err)
	}
	assertSnapshotEqual(t, "mcp sync missing identity", before, snapshotDir(t, dir))
}

func TestMCPLockToggleAndRepeatedQueries(t *testing.T) {
	dir := mcpTestEnv(t)
	t.Setenv("KEYREF_LOCAL_MASTER", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{4}, 32)))
	spec := mcpInitLocal(t)
	mcpPut(t, spec, "tok", localSecret)

	// Also prepare sync cache + identity for sync lock toggling.
	st, err := cache.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	ks, err := keyring.NewDirStore(os.Getenv("KEYREF_KEYRING_DIR"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := device.LoadOrCreate(ks); err != nil {
		t.Fatal(err)
	}

	p, err := config.Locate()
	if err != nil {
		t.Fatal(err)
	}

	// Local session: repeated queries + lock toggle + unlock.
	localSrv := &mcpServer{p: p, spec: spec}
	defer localSrv.close()
	for i := 1; i <= 2; i++ {
		text := mcpList(t, localSrv, i)
		if !strings.Contains(text, `"ref": "tok"`) {
			t.Fatalf("local query %d failed: %q", i, text)
		}
	}
	if err := os.WriteFile(p.LockFile, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, _ := mcpRoundTrip(t, localSrv, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get","arguments":{"ref":"tok"}}}`)
	if text := mcpText(t, resp); !strings.Contains(text, "exit_code: 12") {
		t.Fatalf("locked local get = %q, want exit_code 12", text)
	}
	if err := os.Remove(p.LockFile); err != nil {
		t.Fatal(err)
	}
	resp, _ = mcpRoundTrip(t, localSrv, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get","arguments":{"ref":"tok"}}}`)
	if text := mcpResultText(t, resp); !strings.Contains(text, `"ref": "tok"`) {
		t.Fatalf("unlocked local get = %q", text)
	}

	// Pinning against runtime KEYREF_VAULT change.
	t.Setenv(source.EnvVault, source.SyncName)
	text := mcpList(t, localSrv, 5)
	if !strings.Contains(text, `"ref": "tok"`) {
		t.Fatalf("local MCP session was affected by runtime KEYREF_VAULT: %q", text)
	}

	// Sync session: lock toggle + repeated queries.
	syncSrv := &mcpServer{p: p, spec: source.Spec{Name: source.SyncName, Kind: source.KindSync}}
	defer syncSrv.close()
	for i := 10; i <= 11; i++ {
		text := mcpList(t, syncSrv, i)
		if strings.TrimSpace(text) != "[]" {
			t.Fatalf("sync query %d = %q, want []", i, text)
		}
	}
	if err := os.WriteFile(p.LockFile, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, _ = mcpRoundTrip(t, syncSrv, `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"list","arguments":{}}}`)
	if text := mcpText(t, resp); !strings.Contains(text, "exit_code: 12") {
		t.Fatalf("locked sync list = %q, want exit_code 12", text)
	}
	if err := os.Remove(p.LockFile); err != nil {
		t.Fatal(err)
	}
	if text := mcpList(t, syncSrv, 13); strings.TrimSpace(text) != "[]" {
		t.Fatalf("unlocked sync list = %q, want []", text)
	}
}

