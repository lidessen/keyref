package localvault

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Kind is the backend behind a vault name.
type Kind string

const (
	// KindLocal is an offline, explicitly provisioned SQLite vault.
	KindLocal Kind = "local"
	// KindSync is the paired iOS vault. It is read-only for the CLI: only
	// an owner device may create, edit or delete items.
	KindSync Kind = "sync"
	// KindRemote is the signed-in account vault.
	KindRemote Kind = "remote"
)

const (
	// LocalName is the built-in standalone vault.
	LocalName = "local"
	// SyncName is the built-in paired vault.
	SyncName = "sync"
	// RemoteName is the built-in account vault.
	RemoteName = "remote"
	// SourcesFileName is the vault registry inside the data directory.
	SourcesFileName = "sources.json"
	// LocalDBFileName is the built-in local vault file.
	LocalDBFileName = "local.db"
	// LockFileName is the `keyref lock` flag inside the data directory.
	LockFileName = "locked"
)

// Entry is one configured vault inside sources.json.
type Entry struct {
	Kind Kind   `json:"kind"`
	Path string `json:"path,omitempty"`
}

// Sources is the parsed sources.json with the built-in vaults included.
type Sources struct {
	Default    string
	HasDefault bool
	Entries    map[string]Entry
}

// document is the on-disk shape. Only non-built-in vaults are stored.
type document struct {
	Default string           `json:"default"`
	Sources map[string]Entry `json:"sources"`
}

// BuiltinEntries returns the built-in vaults for a data directory.
func BuiltinEntries(home string) map[string]Entry {
	return map[string]Entry{
		LocalName:  {Kind: KindLocal, Path: filepath.Join(home, LocalDBFileName)},
		SyncName:   {Kind: KindSync},
		RemoteName: {Kind: KindRemote},
	}
}

// IsBuiltin reports whether name is one of the reserved built-in vault names.
func IsBuiltin(name string) bool {
	switch name {
	case LocalName, SyncName, RemoteName:
		return true
	}
	return false
}

// ValidSourceName reports whether name is a legal vault name: 1 to 32
// characters of a-z, 0-9, '-' or '_'.
func ValidSourceName(name string) bool {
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

// ValidateSource checks the name and optional path of a new vault entry.
// Error messages are fixed so caller-provided values are never echoed.
func ValidateSource(name, path string) error {
	if !ValidSourceName(name) {
		return errf("a source name is 1 to 32 characters of a-z, 0-9, '-' or '_'", nil, ErrInvalidConfig)
	}
	if IsBuiltin(name) {
		return errf("a source uses a built-in name", nil, ErrInvalidConfig, ErrBuiltIn)
	}
	if path != "" && !filepath.IsAbs(path) {
		return errf("a source needs an absolute vault path", nil, ErrInvalidConfig)
	}
	return nil
}

// NormalizeSource validates one configured vault and fills in the default
// path for a named local vault. Error messages are fixed so configuration
// values are never echoed.
func NormalizeSource(home, name string, entry Entry) (Entry, error) {
	if !ValidSourceName(name) {
		return Entry{}, errf("a source name is 1 to 32 characters of a-z, 0-9, '-' or '_'", nil, ErrInvalidConfig)
	}
	if IsBuiltin(name) {
		return Entry{}, errf("a source uses a built-in name", nil, ErrInvalidConfig, ErrBuiltIn)
	}
	switch entry.Kind {
	case KindLocal:
		if entry.Path == "" {
			entry.Path = filepath.Join(home, name+".db")
		}
		if !filepath.IsAbs(entry.Path) {
			return Entry{}, errf("a source needs an absolute vault path", nil, ErrInvalidConfig)
		}
		return entry, nil
	default:
		return Entry{}, errf("a source has an unsupported kind", nil, ErrInvalidConfig)
	}
}

// LoadSources strictly parses <home>/sources.json, falling back to the
// built-in defaults when the file does not exist. Unknown fields, unknown
// kinds, relative paths, built-in name overrides and corrupt JSON are
// errors (ErrInvalidConfig), never things to ignore. It never writes the
// filesystem.
func LoadSources(home string) (*Sources, error) {
	if home == "" {
		return nil, errf("vault home is empty", nil, ErrInvalidConfig)
	}
	cfg := &Sources{Default: LocalName, Entries: BuiltinEntries(home)}
	raw, err := os.ReadFile(filepath.Join(home, SourcesFileName))
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return nil, errf("could not read sources.json", err, ErrInvalidConfig)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errf("sources.json must contain a JSON object", nil, ErrInvalidConfig)
	}
	var doc document
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, errf("sources.json is not valid", err, ErrInvalidConfig)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errf("sources.json has trailing content", err, ErrInvalidConfig)
	}
	for name, entry := range doc.Sources {
		if IsBuiltin(name) {
			return nil, errf("a configured source uses a built-in name", nil, ErrInvalidConfig, ErrBuiltIn)
		}
		norm, err := NormalizeSource(home, name, entry)
		if err != nil {
			return nil, err
		}
		cfg.Entries[name] = norm
	}
	if doc.Default != "" {
		if _, ok := cfg.Entries[doc.Default]; !ok {
			return nil, errf("the configured default source is unknown", nil, ErrInvalidConfig, ErrUnknownVault)
		}
		cfg.Default = doc.Default
		cfg.HasDefault = true
	}
	return cfg, nil
}
