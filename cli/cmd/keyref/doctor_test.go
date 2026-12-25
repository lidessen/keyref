package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/keyring"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/proto/remote"
)

func doctorFixture(t *testing.T) config.Paths {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEYREF_HOME", dir)
	t.Setenv(source.EnvVault, "")
	key := bytes.Repeat([]byte{7}, 32)
	t.Setenv("KEYREF_LOCAL_MASTER", base64.StdEncoding.EncodeToString(key))
	vault, err := local.Create(filepath.Join(dir, "local.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = vault.Put(context.Background(), "sample", []byte("synthetic-value-not-for-output"), local.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if err = vault.Close(); err != nil {
		t.Fatal(err)
	}
	return config.Paths{Dir: dir, CacheFile: filepath.Join(dir, "cache.sqlite"), LockFile: filepath.Join(dir, "locked")}
}

func TestDoctorLocalMetadataAndPermissions(t *testing.T) {
	p := doctorFixture(t)
	report, err := inspectDoctor(p, "")
	if err != nil {
		t.Fatal(err)
	}
	if report.Vault != "local" || report.VaultReason != "built-in local default" || report.Schema != "ok (metadata only; key not verified)" || report.KeyAvailable == nil || !*report.KeyAvailable {
		t.Fatalf("unexpected report: %+v", report)
	}
	if report.DirectoryPermissions != "ok" || report.StorePermissions != "ok" {
		t.Fatalf("unexpected permissions: %+v", report)
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(os.Getenv("KEYREF_LOCAL_MASTER"))) || bytes.Contains(data, []byte("synthetic-value-not-for-output")) {
		t.Fatal("report contains sensitive material")
	}
	if err := os.Chmod(p.Dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(p.Dir, "local.db"), 0644); err != nil {
		t.Fatal(err)
	}
	report, err = inspectDoctor(p, "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(report.DirectoryPermissions, "insecure") || !strings.HasPrefix(report.StorePermissions, "insecure") {
		t.Fatalf("missing warning: %+v", report)
	}
	info, _ := os.Stat(p.Dir)
	if info.Mode().Perm() != 0755 {
		t.Fatal("doctor changed directory mode")
	}
	if _, err := os.Stat(source.Path(p)); !os.IsNotExist(err) {
		t.Fatalf("doctor created config: %v", err)
	}
}

func TestDoctorLocalSchemaVersionsAndColumns(t *testing.T) {
	for _, tc := range []struct {
		name string
		sql  string
		want string
	}{
		{"version 0", "PRAGMA user_version = 0", "ok (metadata only; key not verified)"},
		{"version 1", "PRAGMA user_version = 1", "ok (metadata only; key not verified)"},
		{"version 2", "PRAGMA user_version = 2", "ok (metadata only; key not verified)"},
		{"unknown version", "PRAGMA user_version = 3", "unsupported schema version 3"},
		{"missing entries table", "PRAGMA user_version = 0; DROP TABLE entries", "invalid or legacy local schema"},
		{"missing entries column", "PRAGMA user_version = 0; ALTER TABLE entries DROP COLUMN meta", "invalid or legacy local schema"},
		{"missing metadata column", "PRAGMA user_version = 0; ALTER TABLE metadata DROP COLUMN writes", "invalid local schema or metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := doctorFixture(t)
			path := filepath.Join(p.Dir, "local.db")
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(tc.sql); err != nil {
				db.Close()
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			got, _ := doctorSchema(path, source.KindLocal)
			if got != tc.want {
				t.Fatalf("schema = %q; want %q", got, tc.want)
			}
			if tc.name == "version 0" {
				db, err := readOnlyDB(path)
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				var version int
				if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != 0 {
					t.Fatalf("doctor changed version: %d, %v", version, err)
				}
			}
		})
	}
}

func TestDoctorResolutionPrecedenceAndMissing(t *testing.T) {
	p := doctorFixture(t)
	if err := os.WriteFile(source.Path(p), []byte(`{"default":"sync"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		env, override, name string
		reason              source.Reason
	}{
		{"", "", "sync", source.ReasonConfigured},
		{"local", "", "local", source.ReasonEnv},
		{"local", "sync", "sync", source.ReasonFlag},
	} {
		t.Setenv(source.EnvVault, tc.env)
		sel, err := source.ResolveSelection(p, tc.override)
		if err != nil || sel.Spec.Name != tc.name || sel.Reason != tc.reason {
			t.Fatalf("got %s %s %v", sel.Spec.Name, sel.Reason, err)
		}
	}
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("KEYREF_HOME", missing)
	t.Setenv(source.EnvVault, "")
	t.Setenv("KEYREF_LOCAL_MASTER", "invalid")
	paths, err := config.Locate()
	if err != nil {
		t.Fatal(err)
	}
	report, err := inspectDoctor(paths, "")
	if err != nil {
		t.Fatal(err)
	}
	if report.DirectoryPermissions != "missing" || report.StorePermissions != "missing" || report.KeyAvailable == nil || *report.KeyAvailable {
		t.Fatalf("unexpected report: %+v", report)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("doctor created missing directory")
	}
}

func TestDoctorLegacyPairingAndActiveWAL(t *testing.T) {
	p := doctorFixture(t)
	db, err := sql.Open("sqlite", p.CacheFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("CREATE TABLE kv(k TEXT PRIMARY KEY, v BLOB NOT NULL); INSERT INTO kv VALUES ('vault_id', x'01')"); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	sel, err := source.ResolveSelection(p, "")
	if err != nil || sel.Spec.Name != "sync" || sel.Reason != source.ReasonLegacyPaired {
		t.Fatalf("legacy source: %+v %v", sel, err)
	}
	if _, err = os.Stat(source.Path(p)); !os.IsNotExist(err) {
		t.Fatal("legacy source inspection wrote configuration")
	}
	if err = os.WriteFile(p.CacheFile+"-wal", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = source.ResolveSelection(p, ""); err == nil {
		t.Fatal("active WAL was silently ignored")
	}
}

func TestExecDryRunDoesNotSpawnOrExposeValues(t *testing.T) {
	p := doctorFixture(t)
	spec := source.Spec{Name: "local", Kind: source.KindLocal, Path: filepath.Join(p.Dir, "local.db")}
	marker := filepath.Join(p.Dir, "spawned")
	for _, tc := range []struct {
		name string
		argv []string
		ref  string
		want int
		warn bool
	}{
		{"allowed", []string{"/usr/bin/touch", marker}, "sample", 0, false},
		{"advisory", []string{"/usr/bin/tee", marker}, "sample", 0, true},
		{"missing", []string{"/usr/bin/touch", marker}, "absent", 11, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			opts := execOptions{DryRun: true, EnvRefs: []string{"TOKEN=" + tc.ref}, Argv: tc.argv, Stdout: &out, Stderr: &stderr}
			code := runLocalExec(p, opts, spec)
			if code != tc.want {
				t.Fatalf("exit %d; stderr %s", code, stderr.String())
			}
			if strings.Contains(stderr.String(), "Keep credential files out of agent context") != tc.warn {
				t.Fatal("unexpected advisory warning state")
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("child spawned")
			}
			if strings.Contains(out.String()+stderr.String(), "synthetic-value-not-for-output") {
				t.Fatal("secret exposed")
			}
			if code == 0 && (!strings.Contains(out.String(), "sample") || !strings.Contains(out.String(), "TOKEN") || !strings.Contains(out.String(), "environment scrubbed")) {
				t.Fatalf("incomplete plan: %s", out.String())
			}
		})
	}
}

func TestDoctorJSONAndExecDryRunCLI(t *testing.T) {
	p := doctorFixture(t)
	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = oldStdout }()
	code := dispatch("doctor", []string{"--json"})
	w.Close()
	data, err := io.ReadAll(r)
	r.Close()
	if err != nil || code != 0 {
		t.Fatalf("doctor: exit %d, read error %v", code, err)
	}
	var report doctorReport
	if err := json.Unmarshal(data, &report); err != nil || report.Vault != "local" {
		t.Fatalf("invalid doctor JSON: %v", err)
	}
	if !strings.Contains(string(data), `"vault":"local"`) || !strings.Contains(string(data), `"vault_reason":`) || !strings.Contains(string(data), `"key_source":`) {
		t.Fatalf("doctor JSON missing expected keys: %s", data)
	}
	if strings.Contains(string(data), `"source":`) || strings.Contains(string(data), `"source_reason":`) {
		t.Fatalf("doctor JSON still contains legacy source keys: %s", data)
	}
	marker := filepath.Join(p.Dir, "cli-spawned")
	r, w, err = os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	code = dispatch("exec", []string{"--dry-run", "--env", "TOKEN=sample", "--", "/usr/bin/touch", marker})
	w.Close()
	data, err = io.ReadAll(r)
	r.Close()
	if err != nil || code != 0 || !bytes.Contains(data, []byte("command policy: allowed")) {
		t.Fatalf("dry run: exit %d, read error %v, output %s", code, err, data)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("CLI dry run spawned a child")
	}
}

func TestDoctorRemoteSession(t *testing.T) {
	dir := t.TempDir()
	ringDir := filepath.Join(dir, "ring")
	t.Setenv(config.EnvHome, dir)
	t.Setenv(config.EnvServer, "")
	t.Setenv(source.EnvVault, "local")
	t.Setenv("KEYREF_KEYRING_DIR", ringDir)
	p, err := config.Locate()
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://keys.example.com"
	if err := os.WriteFile(filepath.Join(dir, "server.conf"), []byte(origin+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("ab", 32)
	key := bytes.Repeat([]byte{7}, 32)
	session, err := json.Marshal(remote.Session{Token: token, VaultKey: key})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		session   []byte
		available bool
	}{
		{"missing", nil, false},
		{"invalid", []byte("{"), false},
		{"valid", session, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.session != nil {
				store, err := keyring.NewDirStore(ringDir)
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Set("keyref-remote", origin+"|"+dir, string(tc.session)); err != nil {
					t.Fatal(err)
				}
			}
			report, err := inspectDoctor(p, "remote")
			if err != nil {
				t.Fatal(err)
			}
			if report.Vault != "remote" || report.VaultReason != "--vault" || report.Directory != dir ||
				report.Store != origin || report.StorePermissions != "remote" || report.Schema != "remote account vault" ||
				report.KeySource != "KEYREF_KEYRING_DIR" || report.KeyAvailable == nil || *report.KeyAvailable != tc.available {
				t.Fatalf("unexpected report for %s session", tc.name)
			}
			raw, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(key))) {
				t.Fatal("doctor report contains session credentials")
			}
			if tc.session == nil {
				if _, err := os.Stat(ringDir); !os.IsNotExist(err) {
					t.Fatal("doctor created the missing keyring directory")
				}
			}
			if _, err := os.Stat(p.CacheFile); !os.IsNotExist(err) {
				t.Fatal("doctor created a local cache")
			}
		})
	}
}
