package source

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lidessen/keyref/cli/internal/cache"
	"github.com/lidessen/keyref/cli/internal/config"
)

func testPaths(t *testing.T) config.Paths {
	t.Helper()
	return config.Paths{Dir: t.TempDir()}
}

func TestDefaultIsTheLocalVault(t *testing.T) {
	p := testPaths(t)
	spec, err := Resolve(p, "")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Name != LocalName || spec.Kind != KindLocal {
		t.Fatalf("default source = %+v, want local", spec)
	}
	if spec.Path != filepath.Join(p.Dir, "local.db") {
		t.Fatalf("local path = %q", spec.Path)
	}
}

func TestFlagBeatsEnvBeatsConfiguredDefault(t *testing.T) {
	p := testPaths(t)
	if err := SetDefault(p, SyncName); err != nil {
		t.Fatal(err)
	}
	spec, err := Resolve(p, "")
	if err != nil || spec.Name != SyncName {
		t.Fatalf("configured default = %+v, %v", spec, err)
	}
	t.Setenv(EnvVault, LocalName)
	if spec, _ = Resolve(p, ""); spec.Name != LocalName {
		t.Fatalf("environment should win over the configured default, got %+v", spec)
	}
	if spec, _ = Resolve(p, SyncName); spec.Name != SyncName {
		t.Fatalf("--vault should win over the environment, got %+v", spec)
	}
}

// A data directory that already holds a paired vault infers sync as its
// default without writing sources.json.
func TestResolveInfersAPairedVaultAsSync(t *testing.T) {
	p := testPaths(t)
	st, err := cache.Open(p.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetKV("vault_id", []byte("vault-1")); err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	sel, err := ResolveSelection(p, "")
	if err != nil {
		t.Fatal(err)
	}
	if sel.Spec.Name != SyncName || sel.Reason != ReasonLegacyPaired || sel.SavedDefault || sel.Explicit {
		t.Fatalf("legacy selection = %+v, want inferred sync", sel)
	}
	if _, err := os.Stat(Path(p)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ResolveSelection created sources.json: %v", err)
	}
	// An explicitly saved default overrides legacy inference.
	if err := SetDefault(p, LocalName); err != nil {
		t.Fatal(err)
	}
	sel, err = ResolveSelection(p, "")
	if err != nil {
		t.Fatal(err)
	}
	if sel.Spec.Name != LocalName || sel.Reason != ReasonConfigured || !sel.SavedDefault {
		t.Fatalf("configured selection = %+v, want saved local", sel)
	}
}

func TestFreshDirectoryDefaultsToLocal(t *testing.T) {
	p := testPaths(t)
	sel, err := ResolveSelection(p, "")
	if err != nil || sel.Spec.Name != LocalName || sel.Reason != ReasonBuiltinLocal || sel.SavedDefault || sel.Explicit {
		t.Fatalf("fresh default = %+v, %v", sel, err)
	}
	if _, err := os.Stat(Path(p)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ResolveSelection created sources.json: %v", err)
	}
}

func TestAddResolveAndRemove(t *testing.T) {
	p := testPaths(t)
	spec, err := Add(p, "work", "")
	if err != nil {
		t.Fatal(err)
	}
	if spec.Kind != KindLocal || spec.Path != filepath.Join(p.Dir, "work.db") {
		t.Fatalf("added source = %+v", spec)
	}
	if got, err := Resolve(p, "work"); err != nil || got.Path != spec.Path {
		t.Fatalf("resolve added source = %+v, %v", got, err)
	}
	// Adding a source must not change which one is the default.
	if got, _ := Resolve(p, ""); got.Name != LocalName {
		t.Fatalf("default moved to %q", got.Name)
	}
	if err := Remove(p, "work"); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(p, "work"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("removed source still resolves: %v", err)
	}
}

func TestAddCustomAbsolutePath(t *testing.T) {
	p := testPaths(t)
	path := filepath.Join(t.TempDir(), "elsewhere.db")
	spec, err := Add(p, "work", path)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Path != path {
		t.Fatalf("path = %q, want %q", spec.Path, path)
	}
	if _, err := Add(p, "work", path); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate add = %v", err)
	}
}

func TestBuiltinsCannotBeAddedOrRemoved(t *testing.T) {
	p := testPaths(t)
	for _, name := range []string{LocalName, SyncName} {
		if _, err := Add(p, name, ""); !errors.Is(err, ErrBuiltIn) {
			t.Fatalf("add built-in %q = %v", name, err)
		}
		if err := Remove(p, name); !errors.Is(err, ErrBuiltIn) {
			t.Fatalf("remove built-in %q = %v", name, err)
		}
	}
}

func TestInvalidSourceNames(t *testing.T) {
	p := testPaths(t)
	for _, name := range []string{"", "../escape", "Local", "has space", "slash/name", "a-very-long-source-name-over-32-chars"} {
		if _, err := Add(p, name, ""); !errors.Is(err, ErrInvalid) {
			t.Fatalf("name %q accepted: %v", name, err)
		}
	}
}

func TestRelativeVaultPathIsRejected(t *testing.T) {
	p := testPaths(t)
	if _, err := Add(p, "work", "relative.db"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("relative path accepted: %v", err)
	}
}

func TestUnknownSourceIsAnError(t *testing.T) {
	p := testPaths(t)
	if _, err := Resolve(p, "nope"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown source = %v", err)
	}
	if err := SetDefault(p, "nope"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown default = %v", err)
	}
}

// The configuration is a security-relevant knob: unknown fields and
// unsupported kinds are errors, never something to ignore.
func TestLoadIsStrict(t *testing.T) {
	p := testPaths(t)
	cases := []string{
		`{"default":"local","bogus":true}`,
		`{"default":"nope"}`,
		`{"sources":{"x":{"kind":"cloud","path":"/tmp/x.db"}}}`,
		`{"sources":{"x":{"kind":"local","path":"relative.db"}}}`,
		`{"sources":{"local":{"kind":"local","path":"/tmp/x.db"}}}`,
		`{not json`,
	}
	for _, body := range cases {
		if err := os.WriteFile(Path(p), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Fatalf("configuration %q was accepted", body)
		}
	}
}

func TestRemoveResetsTheDefault(t *testing.T) {
	p := testPaths(t)
	if _, err := Add(p, "work", ""); err != nil {
		t.Fatal(err)
	}
	if err := SetDefault(p, "work"); err != nil {
		t.Fatal(err)
	}
	if err := Remove(p, "work"); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Default != LocalName {
		t.Fatalf("default after removing the default source = %q", cfg.Default)
	}
}

func TestSpecsAreSortedAndIncludeBuiltins(t *testing.T) {
	p := testPaths(t)
	if _, err := Add(p, "work", ""); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	specs := cfg.Specs()
	if len(specs) != 4 {
		t.Fatalf("specs = %+v", specs)
	}
	if specs[0].Name != LocalName || specs[1].Name != RemoteName || specs[2].Name != SyncName || specs[3].Name != "work" {
		t.Fatalf("order = %+v", specs)
	}
}

func TestUnifiedPriorityAndIgnoresLegacyEnv(t *testing.T) {
	p := testPaths(t)
	if _, err := Add(p, "work", ""); err != nil {
		t.Fatal(err)
	}
	// KEYREF_SOURCE must be completely ignored.
	t.Setenv("KEYREF_SOURCE", "work")
	t.Setenv(EnvVault, "")
	sel, err := ResolveSelection(p, "")
	if err != nil || sel.Spec.Name != LocalName || sel.Reason != ReasonBuiltinLocal {
		t.Fatalf("KEYREF_SOURCE affected resolution: %+v, %v", sel, err)
	}

	// Legacy paired cache wins over built-in local without writing sources.json.
	st, err := cache.Open(p.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetKV("vault_id", []byte("legacy-vault")); err != nil {
		st.Close()
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(Path(p)); err != nil {
		t.Fatal(err)
	}
	sel, err = ResolveSelection(p, "")
	if err != nil || sel.Spec.Name != SyncName || sel.Reason != ReasonLegacyPaired {
		t.Fatalf("legacy paired resolution = %+v, %v", sel, err)
	}

	// Saved default in sources.json beats legacy paired cache.
	if _, err := Add(p, "work", ""); err != nil {
		t.Fatal(err)
	}
	if err := SetDefault(p, "work"); err != nil {
		t.Fatal(err)
	}
	sel, err = ResolveSelection(p, "")
	if err != nil || sel.Spec.Name != "work" || sel.Reason != ReasonConfigured || !sel.SavedDefault {
		t.Fatalf("saved default resolution = %+v, %v", sel, err)
	}

	// KEYREF_VAULT beats saved default.
	t.Setenv(EnvVault, LocalName)
	sel, err = ResolveSelection(p, "")
	if err != nil || sel.Spec.Name != LocalName || sel.Reason != ReasonEnv || !sel.Explicit {
		t.Fatalf("KEYREF_VAULT resolution = %+v, %v", sel, err)
	}

	// --vault beats KEYREF_VAULT.
	sel, err = ResolveSelection(p, RemoteName)
	if err != nil || sel.Spec.Name != RemoteName || sel.Reason != ReasonFlag || !sel.Explicit {
		t.Fatalf("--vault resolution = %+v, %v", sel, err)
	}
}

func TestCorruptCacheNeverFallsBackToLocal(t *testing.T) {
	p := testPaths(t)
	cachePath := filepath.Join(p.Dir, cache.CacheFileName)
	if err := os.WriteFile(cachePath, []byte("corrupt-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveSelection(p, ""); err == nil {
		t.Fatal("ResolveSelection fell back to local on corrupt cache")
	}
	if _, err := os.Stat(Path(p)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sources.json was created on corrupt cache: %v", err)
	}
}

func TestCheckOperationCapabilityMatrix(t *testing.T) {
	local := Spec{Name: LocalName, Kind: KindLocal}
	sync := Spec{Name: SyncName, Kind: KindSync}
	remote := Spec{Name: RemoteName, Kind: KindRemote}
	for _, tc := range []struct {
		name    string
		spec    Spec
		op      string
		wantErr string
	}{
		{"local list", local, "list", ""},
		{"local reveal", local, "get --reveal", ""},
		{"local ssh", local, "exec --ssh", ""},
		{"local stdin-login", local, "exec --stdin-login", ""},
		{"local reply", local, "exec --reply", ""},
		{"sync list", sync, "list", ""},
		{"sync get", sync, "get", ""},
		{"sync reveal", sync, "get --reveal", "never prints a synced secret"},
		{"sync set", sync, "set", "read-only"},
		{"sync delete", sync, "delete", "read-only"},
		{"sync rename", sync, "rename", "local vaults"},
		{"sync ssh injection", sync, "exec --ssh", "SSH credentials are supported on local vaults"},
		{"sync stdin-login", sync, "exec --stdin-login", ""},
		{"sync reply", sync, "exec --reply", ""},
		{"sync mcp", sync, "mcp", ""},
		{"remote list", remote, "list", ""},
		{"remote get", remote, "get", ""},
		{"remote set", remote, "set", ""},
		{"remote delete", remote, "delete", ""},
		{"remote exec", remote, "exec", ""},
		{"remote reveal", remote, "get --reveal", "reveal is available only on local vaults"},
		{"remote stdin-login", remote, "exec --stdin-login", "--stdin-login is not supported for source \"remote\""},
		{"remote ssh", remote, "exec --ssh", "SSH credentials are supported on local vaults"},
		{"remote reply", remote, "exec --reply", "--reply is not supported for source \"remote\""},
		{"remote allow-argv", remote, "exec --allow-argv", "--allow-argv is not supported for source \"remote\""},
		{"remote env", remote, "exec --env", ""},
		{"sync allow-argv", sync, "exec --allow-argv", ""},
		{"remote mcp", remote, "mcp", "mcp is not supported for source \"remote\""},
		{"remote init", remote, "init", "only supported on local vaults"},
		{"remote rename", remote, "rename", "only supported on local vaults"},
		{"remote ssh command", remote, "ssh", "only supported on local vaults"},
		{"remote import-env", remote, "import-env", "only supported on local vaults"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.spec.CheckOperation(tc.op)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("CheckOperation(%q) = %v, want nil", tc.op, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("CheckOperation(%q) = %v, want error containing %q", tc.op, err, tc.wantErr)
			}
		})
	}
}
