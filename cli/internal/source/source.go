// Package source selects which credential source a keyref command
// operates on: the standalone local vault (the default) or the paired,
// synchronized vault. One command surface covers both — there is no
// separate "local" subcommand.
//
// Precedence is --vault, then the KEYREF_VAULT environment variable,
// then the explicitly saved default in sources.json, then legacy paired
// vault inference (sync), then the built-in local vault.
package source

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lidessen/keyref/cli/internal/atomicfile"
	"github.com/lidessen/keyref/cli/internal/cache"
	"github.com/lidessen/keyref/cli/internal/config"
)

// Kind is the backend behind a source name.
type Kind string

const (
	// KindLocal is an offline, explicitly provisioned SQLite vault.
	KindLocal Kind = "local"
	// KindSync is the paired iOS vault. It is read-only for the CLI:
	// only an owner device may create, edit or delete items.
	KindSync Kind = "sync"
	// KindRemote is the signed-in account vault.
	KindRemote Kind = "remote"
)

const (
	// LocalName is the built-in standalone vault.
	LocalName = "local"
	// SyncName is the built-in paired vault.
	SyncName   = "sync"
	RemoteName = "remote"
	// EnvVault overrides the configured default vault.
	EnvVault = "KEYREF_VAULT"
	// FileName is the sources configuration inside the 0700 data directory.
	FileName = "sources.json"
)

// Reason describes how a vault selection was resolved.
type Reason string

const (
	ReasonFlag         Reason = "--vault"
	ReasonEnv          Reason = EnvVault
	ReasonConfigured   Reason = "sources.json"
	ReasonLegacyPaired Reason = "legacy paired vault inference"
	ReasonBuiltinLocal Reason = "built-in local default"
)

// Selection is the resolved vault choice along with its provenance.
type Selection struct {
	Spec         Spec
	Reason       Reason
	Explicit     bool
	SavedDefault bool
}

var (
	ErrUnknown = errors.New("unknown source")
	ErrInvalid = errors.New("invalid source")
	ErrBuiltIn = errors.New("built-in source")
)

// Spec is the resolved source of one command.
type Spec struct {
	Name string
	Kind Kind
	// Path is the local vault file; empty for the paired vault.
	Path string
}

// Entry is one configured source.
type Entry struct {
	Kind Kind   `json:"kind"`
	Path string `json:"path,omitempty"`
}

// Config is the resolved sources configuration, built-ins included.
type Config struct {
	Default    string
	HasDefault bool
	Sources    map[string]Entry
}

// document is the on-disk shape. Only non-built-in sources are stored.
type document struct {
	Default string           `json:"default"`
	Sources map[string]Entry `json:"sources"`
}

// Path is the configuration file location.
func Path(p config.Paths) string { return filepath.Join(p.Dir, FileName) }

func builtins(p config.Paths) map[string]Entry {
	return map[string]Entry{
		LocalName:  {Kind: KindLocal, Path: filepath.Join(p.Dir, "local.db")},
		SyncName:   {Kind: KindSync},
		RemoteName: {Kind: KindRemote},
	}
}

// Load reads sources.json, falling back to the built-in defaults when
// the file does not exist. Unknown fields and unknown kinds are errors
// rather than things to ignore.
func Load(p config.Paths) (*Config, error) {
	cfg := &Config{Default: LocalName, Sources: builtins(p)}
	raw, err := os.ReadFile(Path(p))
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}
	var doc document
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	for name, entry := range doc.Sources {
		if _, built := cfg.Sources[name]; built {
			return nil, fmt.Errorf("%w: %q is built in", ErrBuiltIn, name)
		}
		e, err := normalize(p, name, entry)
		if err != nil {
			return nil, err
		}
		cfg.Sources[name] = e
	}
	if doc.Default != "" {
		if _, ok := cfg.Sources[doc.Default]; !ok {
			return nil, fmt.Errorf("%w: default %q", ErrUnknown, doc.Default)
		}
		cfg.Default = doc.Default
		cfg.HasDefault = true
	}
	return cfg, nil
}

// save persists the default and the non-built-in sources. Callers hold
// the configuration lock; the write itself is atomic.
func save(p config.Paths, cfg *Config) error {
	defaultName := ""
	if cfg.HasDefault {
		defaultName = cfg.Default
	}
	doc := document{Default: defaultName, Sources: map[string]Entry{}}
	for name, entry := range cfg.Sources {
		if _, built := builtins(p)[name]; built {
			continue
		}
		doc.Sources[name] = entry
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(Path(p), append(raw, '\n'))
}

func legacyPaired(p config.Paths) (bool, error) {
	cachePath := filepath.Join(p.Dir, cache.CacheFileName)
	st, err := cache.OpenReadOnly(p.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("could not open the sync cache %s: %w", cachePath, err)
	}
	paired, getErr := st.HasVaultID()
	closeErr := st.Close()
	if getErr != nil {
		return false, fmt.Errorf("could not read the sync cache %s: %w", cachePath, getErr)
	}
	if closeErr != nil {
		return false, fmt.Errorf("could not close the sync cache %s: %w", cachePath, closeErr)
	}
	return paired, nil
}

func defaultSelection(p config.Paths, cfg *Config) (Selection, error) {
	if cfg.HasDefault {
		entry := cfg.Sources[cfg.Default]
		return Selection{
			Spec:         Spec{Name: cfg.Default, Kind: entry.Kind, Path: entry.Path},
			Reason:       ReasonConfigured,
			SavedDefault: true,
		}, nil
	}
	paired, err := legacyPaired(p)
	if err != nil {
		return Selection{}, err
	}
	if paired {
		entry := cfg.Sources[SyncName]
		return Selection{
			Spec:   Spec{Name: SyncName, Kind: entry.Kind, Path: entry.Path},
			Reason: ReasonLegacyPaired,
		}, nil
	}
	entry := cfg.Sources[LocalName]
	return Selection{
		Spec:   Spec{Name: LocalName, Kind: entry.Kind, Path: entry.Path},
		Reason: ReasonBuiltinLocal,
	}, nil
}

// DefaultSelection returns the effective default vault without applying
// --vault or KEYREF_VAULT and without writing sources.json.
func DefaultSelection(p config.Paths) (Selection, error) {
	cfg, err := Load(p)
	if err != nil {
		return Selection{}, err
	}
	return defaultSelection(p, cfg)
}

// ResolveSelection resolves the vault choice through the unified priority
// chain: --vault > KEYREF_VAULT > sources.json saved default > legacy
// paired vault inference (sync) > local. It is strictly read-only.
func ResolveSelection(p config.Paths, override string) (Selection, error) {
	cfg, err := Load(p)
	if err != nil {
		return Selection{}, err
	}
	name := strings.TrimSpace(override)
	reason := ReasonFlag
	if name == "" {
		name = strings.TrimSpace(os.Getenv(EnvVault))
		reason = ReasonEnv
	}
	if name != "" {
		entry, ok := cfg.Sources[name]
		if !ok {
			return Selection{}, fmt.Errorf("%w: %q (see keyref vault list)", ErrUnknown, name)
		}
		return Selection{
			Spec:     Spec{Name: name, Kind: entry.Kind, Path: entry.Path},
			Reason:   reason,
			Explicit: true,
		}, nil
	}
	return defaultSelection(p, cfg)
}

// Resolve picks the source for one command without modifying disk state.
func Resolve(p config.Paths, override string) (Spec, error) {
	sel, err := ResolveSelection(p, override)
	if err != nil {
		return Spec{}, err
	}
	return sel.Spec, nil
}

// CheckOperation rejects operations that have no implementation for a
// source. An operation is a command name ("list", "get", "set", ...) or a
// command-qualified injection capability ("get --reveal",
// "exec --stdin-login", "exec --ssh", "exec --reply").
func (s Spec) CheckOperation(operation string) error {
	switch operation {
	case "get --reveal":
		if s.Kind == KindLocal {
			return nil
		}
		if s.Kind == KindSync {
			return fmt.Errorf("--reveal is not available on the paired vault: the CLI never prints a synced secret")
		}
		return fmt.Errorf("--reveal is not supported for source %q: reveal is available only on local vaults", s.Name)
	case "exec --ssh":
		if s.Kind != KindLocal {
			return fmt.Errorf("SSH credentials are supported on local vaults")
		}
		return nil
	case "exec --stdin-login", "exec --reply", "exec --allow-argv":
		if s.Kind == KindRemote {
			return fmt.Errorf("%s is not supported for source %q", strings.TrimPrefix(operation, "exec "), s.Name)
		}
		return nil
	}
	switch s.Kind {
	case KindRemote:
		switch operation {
		case "list", "get", "set", "delete", "exec", "status", "doctor",
			"exec --env", "exec --pass", "exec --stdin", "exec --fd",
			"exec --fd-template", "exec --fd-raw", "exec --pty":
			return nil
		case "mcp":
			return fmt.Errorf("mcp is not supported for source %q", s.Name)
		case "init", "rename", "ssh", "import-env":
			return fmt.Errorf("%s is only supported on local vaults", operation)
		default:
			return fmt.Errorf("%s is not supported for source %q", operation, s.Name)
		}
	case KindSync:
		switch operation {
		case "list", "get", "exec", "mcp", "status", "doctor",
			"exec --env", "exec --pass", "exec --stdin", "exec --stdin-login",
			"exec --fd", "exec --fd-template", "exec --fd-raw", "exec --allow-argv",
			"exec --pty", "exec --reply":
			return nil
		case "set", "delete":
			return fmt.Errorf("%s is not supported for source %q: the paired vault is read-only for the CLI", operation, s.Name)
		case "init", "rename", "ssh", "import-env":
			return fmt.Errorf("%s is only supported on local vaults", operation)
		default:
			return fmt.Errorf("%s is not supported for source %q", operation, s.Name)
		}
	default:
		return nil
	}
}

// Specs lists every source, sorted by name.
func (c *Config) Specs() []Spec {
	out := make([]Spec, 0, len(c.Sources))
	for name, entry := range c.Sources {
		out = append(out, Spec{Name: name, Kind: entry.Kind, Path: entry.Path})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// SetDefault persists the source used when neither --vault nor
// KEYREF_VAULT is given.
func SetDefault(p config.Paths, name string) error {
	return atomicfile.WithLock(Path(p), func() error {
		cfg, err := Load(p)
		if err != nil {
			return err
		}
		if _, ok := cfg.Sources[name]; !ok {
			return fmt.Errorf("%w: %q", ErrUnknown, name)
		}
		cfg.Default = name
		cfg.HasDefault = true
		return save(p, cfg)
	})
}

// ValidateAdd checks the name and optional path of a new source without
// resolving or creating configuration paths.
func ValidateAdd(name, path string) error {
	if !validName(name) {
		return fmt.Errorf("%w: a source name is 1 to 32 characters of a-z, 0-9, '-' or '_'", ErrInvalid)
	}
	switch name {
	case LocalName, SyncName, RemoteName:
		return fmt.Errorf("%w: %q", ErrBuiltIn, name)
	}
	if path != "" && !filepath.IsAbs(path) {
		return fmt.Errorf("%w: source %q needs an absolute vault path", ErrInvalid, name)
	}
	return nil
}

// Add registers another local vault under its own name.
func Add(p config.Paths, name, path string) (Spec, error) {
	if err := ValidateAdd(name, path); err != nil {
		return Spec{}, err
	}
	var spec Spec
	err := atomicfile.WithLock(Path(p), func() error {
		cfg, err := Load(p)
		if err != nil {
			return err
		}
		if _, exists := cfg.Sources[name]; exists {
			return fmt.Errorf("%w: source %q already exists", ErrInvalid, name)
		}
		entry, err := normalize(p, name, Entry{Kind: KindLocal, Path: path})
		if err != nil {
			return err
		}
		cfg.Sources[name] = entry
		if err := save(p, cfg); err != nil {
			return err
		}
		spec = Spec{Name: name, Kind: entry.Kind, Path: entry.Path}
		return nil
	})
	return spec, err
}

// Remove drops a registered source. The vault file itself is left alone.
func Remove(p config.Paths, name string) error {
	if _, built := builtins(p)[name]; built {
		return fmt.Errorf("%w: %q cannot be removed", ErrBuiltIn, name)
	}
	return atomicfile.WithLock(Path(p), func() error {
		cfg, err := Load(p)
		if err != nil {
			return err
		}
		if _, ok := cfg.Sources[name]; !ok {
			return fmt.Errorf("%w: %q", ErrUnknown, name)
		}
		delete(cfg.Sources, name)
		if cfg.Default == name {
			cfg.Default = LocalName
			cfg.HasDefault = false
		}
		return save(p, cfg)
	})
}

func normalize(p config.Paths, name string, entry Entry) (Entry, error) {
	if !validName(name) {
		return Entry{}, fmt.Errorf("%w: source name %q", ErrInvalid, name)
	}
	switch entry.Kind {
	case KindLocal:
		if entry.Path == "" {
			entry.Path = filepath.Join(p.Dir, name+".db")
		}
		if !filepath.IsAbs(entry.Path) {
			return Entry{}, fmt.Errorf("%w: source %q needs an absolute vault path", ErrInvalid, name)
		}
		return entry, nil
	default:
		return Entry{}, fmt.Errorf("%w: source %q has unsupported kind %q", ErrInvalid, name, entry.Kind)
	}
}

func validName(name string) bool {
	if name == "" || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}
