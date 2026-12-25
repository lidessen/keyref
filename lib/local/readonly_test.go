package local

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"

	keycrypto "github.com/lidessen/keyref/proto/crypto"
)

func TestOpenReadOnlyPreMetaSchemaInvariance(t *testing.T) {
	s, path := legacyStoreForTest(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	past := time.Date(2025, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	beforeBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	ro, err := OpenReadOnly(path, keyForTest())
	if err != nil {
		t.Fatalf("OpenReadOnly on pre-meta vault: %v", err)
	}
	defer ro.Close()

	// List must omit pre-meta rows without backfilling or erroring.
	items, err := ro.List(context.Background())
	if err != nil || len(items) != 0 {
		t.Fatalf("List on pre-meta read-only store = %+v, %v; want empty", items, err)
	}

	// Stat must preserve Incomplete reporting without adding meta column.
	m, err := ro.Stat(context.Background(), "legacy")
	if err != nil || !m.Incomplete || m.Masked != "***" || m.Bytes != 0 || m.UpdatedAt != 0 {
		t.Fatalf("Stat on pre-meta read-only store = %+v, %v", m, err)
	}
	if _, err := ro.Stat(context.Background(), "absent"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Stat missing on pre-meta read-only store = %v, want ErrNotFound", err)
	}

	// Use must NOT backfill metadata on a read-only store.
	if err := ro.Use(context.Background(), "legacy", func(v []byte) error {
		if string(v) != "synthetic-value" {
			t.Errorf("unexpected secret value %q", v)
		}
		return nil
	}); err != nil {
		t.Fatalf("Use on pre-meta read-only store: %v", err)
	}

	// All write paths must return ErrReadOnly.
	if _, err := ro.Put(context.Background(), "new-ref", []byte("value"), PutOptions{}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Put on read-only = %v, want ErrReadOnly", err)
	}
	if err := ro.Delete(context.Background(), "legacy"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Delete on read-only = %v, want ErrReadOnly", err)
	}
	if err := ro.Rename(context.Background(), "legacy", "renamed"); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Rename on read-only = %v, want ErrReadOnly", err)
	}
	if _, err := ro.Import(context.Background(), []ImportItem{{Ref: "a", Value: []byte("b")}}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Import on read-only = %v, want ErrReadOnly", err)
	}

	if err := ro.Close(); err != nil {
		t.Fatal(err)
	}
	afterBytes, _ := os.ReadFile(path)
	afterInfo, _ := os.Stat(path)
	if !bytes.Equal(beforeBytes, afterBytes) || afterInfo.Mode().Perm() != beforeInfo.Mode().Perm() || !afterInfo.ModTime().Equal(beforeInfo.ModTime()) {
		t.Fatal("OpenReadOnly mutated pre-meta vault bytes, permissions, or mtime")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("OpenReadOnly created sidecar %s", suffix)
		}
	}
}

func TestOpenReadOnlyDecodesLegacyAllowCommandsInMemory(t *testing.T) {
	path := pathForTest(t)
	key := keyForTest()
	s, err := Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put(context.Background(), "fixture", []byte("synthetic-value"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	id, err := s.entryID("fixture")
	if err != nil {
		t.Fatal(err)
	}
	aad, err := keycrypto.MetaAAD(s.id, id)
	if err != nil {
		t.Fatal(err)
	}
	old, err := keycrypto.SealBlob(s.metaKey, aad, []byte(`{"v":1,"ref":"fixture","bytes":15,"masked":"***","policy":{"allowCommands":["neowind"],"allowedHosts":["example.com"],"allowArgv":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE entries SET meta=? WHERE id=?", old, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("PRAGMA user_version=1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	past := time.Date(2025, 2, 3, 4, 5, 6, 0, time.UTC)
	if err := os.Chtimes(path, past, past); err != nil {
		t.Fatal(err)
	}
	beforeBytes, _ := os.ReadFile(path)
	beforeInfo, _ := os.Stat(path)

	ro, err := OpenReadOnly(path, key)
	if err != nil {
		t.Fatalf("OpenReadOnly on v1 vault: %v", err)
	}
	items, err := ro.List(context.Background())
	if err != nil || len(items) != 1 {
		t.Fatalf("List on v1 read-only vault = %+v, %v", items, err)
	}
	if len(items[0].Policy.ExpectedCommands) != 1 || items[0].Policy.ExpectedCommands[0] != "neowind" {
		t.Fatalf("legacy allowCommands not decoded in memory: %+v", items[0].Policy)
	}
	m, err := ro.Stat(context.Background(), "fixture")
	if err != nil || len(m.Policy.ExpectedCommands) != 1 || m.Policy.ExpectedCommands[0] != "neowind" || !m.Policy.AllowArgv {
		t.Fatalf("Stat on v1 read-only vault = %+v, %v", m, err)
	}
	if err := ro.Close(); err != nil {
		t.Fatal(err)
	}

	afterBytes, _ := os.ReadFile(path)
	afterInfo, _ := os.Stat(path)
	if !bytes.Equal(beforeBytes, afterBytes) || afterInfo.Mode().Perm() != beforeInfo.Mode().Perm() || !afterInfo.ModTime().Equal(beforeInfo.ModTime()) {
		t.Fatal("OpenReadOnly mutated v1 vault bytes, permissions, or mtime")
	}

	// Write open still migrates user_version to 2 and renames allowCommands.
	rw, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer rw.Close()
	var version int
	if err := rw.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != MetadataSchemaVersion {
		t.Fatalf("write Open did not migrate user_version: %d, %v", version, err)
	}
}

func TestOpenReadOnlyAndReadStoreIDRejectActiveWAL(t *testing.T) {
	path := pathForTest(t)
	key := keyForTest()
	s, err := Create(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Sidecar -wal file.
	if err := os.WriteFile(path+"-wal", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReadOnly(path, key); err == nil {
		t.Fatal("OpenReadOnly accepted active -wal file")
	}
	if _, err := ReadStoreID(path); err == nil {
		t.Fatal("ReadStoreID accepted active -wal file")
	}
	_ = os.Remove(path + "-wal")

	// WAL-mode header without sidecar files.
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA journal_mode = WAL"); err != nil {
		db.Close()
		t.Fatal(err)
	}
	db.Close()
	_ = os.Remove(path + "-wal")
	_ = os.Remove(path + "-shm")
	if _, err := OpenReadOnly(path, key); err == nil {
		t.Fatal("OpenReadOnly accepted WAL-mode DB")
	}
	if _, err := ReadStoreID(path); err == nil {
		t.Fatal("ReadStoreID accepted WAL-mode DB")
	}
}
