package main

import (
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/cli/internal/source"
	"github.com/lidessen/keyref/lib/local"
	"golang.org/x/term"
)

type doctorReport struct {
	Source               string `json:"source"`
	SourceReason         string `json:"source_reason"`
	Directory            string `json:"directory"`
	DirectoryPermissions string `json:"directory_permissions"`
	Store                string `json:"store"`
	StorePermissions     string `json:"store_permissions"`
	KeyAvailable         *bool  `json:"key_available"`
	KeySource            string `json:"key_source"`
	TTYAvailable         bool   `json:"tty_available"`
	Schema               string `json:"schema"`
}

func readOnlyDB(path string) (*sql.DB, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("database path is not a regular file")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(path + suffix); err == nil {
			return nil, errors.New("active WAL requires a live database check")
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	var hdr [20]byte
	n, _ := f.Read(hdr[:])
	f.Close()
	if n == len(hdr) && string(hdr[:16]) == "SQLite format 3\x00" && (hdr[18] == 2 || hdr[19] == 2) {
		return nil, errors.New("WAL-mode database cannot be opened safely read-only")
	}
	u := &url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_busy_timeout=5000"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec("PRAGMA query_only = ON"); err != nil {
		db.Close()
		return nil, err
	}
	if err = db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func doctorMode(path string, mode os.FileMode, dir bool) string {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return "missing"
	}
	if err != nil {
		return "unavailable"
	}
	if (dir && !info.IsDir()) || (!dir && !info.Mode().IsRegular()) {
		return "invalid type"
	}
	if info.Mode().Perm() != mode || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return fmt.Sprintf("insecure (%04o; expected %04o)", info.Mode().Perm(), mode)
	}
	return "ok"
}

func doctorSchema(path string, kind source.Kind) (string, string) {
	db, err := readOnlyDB(path)
	if err != nil {
		return "unavailable (missing, unreadable, or active WAL)", ""
	}
	defer db.Close()
	if kind == source.KindSync {
		var n int
		if err := db.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('kv','items','grants')").Scan(&n); err != nil || n != 3 {
			return "invalid sync schema", ""
		}
		return "ok (sync schema; key not verified)", ""
	}
	var id string
	var blobLen, writes, version int
	err = db.QueryRow("SELECT id, length(check_blob), writes FROM metadata").Scan(&id, &blobLen, &writes)
	if err != nil || len(id) != 32 || blobLen < 28 || blobLen > 128 || writes < 1 {
		return "invalid local schema or metadata", ""
	}
	if _, err := hex.DecodeString(id); err != nil || strings.ToLower(id) != id {
		return "invalid local metadata", ""
	}
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return "invalid local schema", ""
	}
	rows, err := db.Query("SELECT id, meta, blob FROM entries LIMIT 0")
	if err != nil {
		return "invalid or legacy local schema", id
	}
	rows.Close()
	// Opening an older vault migrates its metadata. Doctor stays read-only.
	if version < 0 || version > local.MetadataSchemaVersion {
		return fmt.Sprintf("unsupported schema version %d", version), id
	}
	return "ok (metadata only; key not verified)", id
}

func doctorKey(id string) (*bool, string) {
	available := false
	if value, ok := os.LookupEnv("KEYREF_LOCAL_MASTER"); ok {
		key, err := base64.StdEncoding.Strict().DecodeString(value)
		available = err == nil && len(key) == 32
		clear(key)
		return &available, "KEYREF_LOCAL_MASTER"
	}
	if id == "" {
		return nil, "unknown (store metadata unavailable)"
	}
	keySource := "keyring"
	if os.Getenv("KEYREF_KEYRING_DIR") != "" {
		keySource = "KEYREF_KEYRING_DIR"
	}
	ks, err := secretStoreReadOnlyOrError()
	if err != nil {
		return &available, keySource
	}
	encoded, err := ks.Get("keyref", "local-master-"+id)
	if err == nil {
		key, e := base64.StdEncoding.Strict().DecodeString(encoded)
		available = e == nil && len(key) == 32
		clear(key)
	}
	return &available, keySource
}

func doctorRemoteKey(p config.Paths) (*bool, string) {
	available := false
	keySource := "keyring"
	if os.Getenv("KEYREF_KEYRING_DIR") != "" {
		keySource = "KEYREF_KEYRING_DIR"
	}
	c, err := newRemoteClient(p)
	if err != nil {
		return &available, keySource
	}
	ks, err := secretStoreReadOnlyOrError()
	if err != nil {
		return &available, keySource
	}
	if c.loadSession(p, ks) == nil {
		clear(c.session.VaultKey)
		available = true
	}
	return &available, keySource
}

func inspectDoctor(p config.Paths, override string) (doctorReport, error) {
	var report doctorReport
	sel, err := source.ResolveSelection(p, override)
	if err != nil {
		return report, err
	}
	spec := sel.Spec
	report.Source, report.SourceReason = spec.Name, string(sel.Reason)
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err == nil {
		report.TTYAvailable = term.IsTerminal(int(tty.Fd()))
		tty.Close()
	}
	if spec.Kind == source.KindRemote {
		report.Directory = p.Dir
		report.DirectoryPermissions = doctorMode(p.Dir, 0700, true)
		report.Store = config.Origin(p)
		report.StorePermissions = "remote"
		report.Schema = "remote account vault"
		report.KeyAvailable, report.KeySource = doctorRemoteKey(p)
		return report, nil
	}
	report.Store = spec.Path
	if spec.Kind == source.KindSync {
		report.Store = p.CacheFile
	}
	report.Directory = filepath.Dir(report.Store)
	report.DirectoryPermissions = doctorMode(report.Directory, 0700, true)
	report.StorePermissions = doctorMode(report.Store, 0600, false)
	var id string
	report.Schema, id = doctorSchema(report.Store, spec.Kind)
	report.KeySource = "not checked for sync source"
	if spec.Kind == source.KindLocal {
		report.KeyAvailable, report.KeySource = doctorKey(id)
	}
	return report, nil
}

func cmdDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	jsonOut := fs.Bool("json", false, "print JSON")
	vault := fs.String("vault", "", "vault to inspect")
	doc := commandHelp{
		args:    "[--vault NAME] [--json]",
		summary: "Diagnose the selected vault without changing it.",
		groups: []flagGroup{
			{"Vault", []string{"vault NAME"}},
			{"Output", []string{"json"}},
		},
		examples: []string{
			"keyref doctor",
			"keyref doctor --vault local --json",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("doctor", err)
	}
	if len(rest) != 0 {
		return usageError("doctor", "unexpected argument %q", rest[0])
	}
	p, err := config.Locate()
	if err != nil {
		return fatalf(1, "cannot resolve data directory")
	}
	report, err := inspectDoctor(p, *vault)
	if err != nil {
		return fatalf(1, "cannot resolve source: %v", err)
	}
	if *jsonOut {
		if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
			return fatalf(1, "cannot write report")
		}
		return 0
	}
	key := "unknown"
	if report.KeyAvailable != nil {
		key = yesNo(*report.KeyAvailable)
	}
	fmt.Printf("source: %s (%s)\ndirectory: %s (%s)\nstore: %s (%s)\nkey available: %s (%s)\n/dev/tty: %s\nschema: %s\n", report.Source, report.SourceReason, report.Directory, report.DirectoryPermissions, report.Store, report.StorePermissions, key, report.KeySource, yesNo(report.TTYAvailable), report.Schema)
	return 0
}
