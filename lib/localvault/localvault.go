// Package localvault locates, provisions and opens the default local
// (offline) vault layout used by the keyref CLI and by embedders that
// follow the same on-disk conventions.
//
// Path resolution reads <home>/sources.json strictly and never writes the
// filesystem. Master keys come from KEYREF_LOCAL_MASTER or the OS keyring
// (or the directory store named by KEYREF_KEYRING_DIR). Read-only
// operations never create directories, files or change permissions, and a
// present <home>/locked flag fails closed.
package localvault

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/lidessen/keyref/lib/local"
	keycrypto "github.com/lidessen/keyref/proto/crypto"
)

// Environment variables accepted by this package.
const (
	// EnvHome overrides the keyref data directory.
	EnvHome = "KEYREF_HOME"
	// EnvVault selects a named vault from sources.json.
	EnvVault = "KEYREF_VAULT"
	// EnvMaster carries the master key as the standard base64 encoding of
	// 32 random bytes. It wins over the keyring, so a headless caller never
	// needs one.
	EnvMaster = "KEYREF_LOCAL_MASTER"
	// EnvKeyringDir selects a directory-backed keyring instead of the OS
	// keyring (tests, e2e runs and headless installations).
	EnvKeyringDir = "KEYREF_KEYRING_DIR"
)

const (
	keyringService = "keyref"
	keyringPrefix  = "local-master-"
)

// Exported errors carry fixed, safe messages. They never include base64
// keys, decoded key bytes, plaintext values or raw SQL. Underlying causes
// stay reachable through errors.Is/As where they are safe to inspect.
var (
	// ErrUnknownVault reports a vault name that no configured or built-in
	// vault provides.
	ErrUnknownVault = errors.New("unknown vault")
	// ErrInvalidConfig reports an unreadable or invalid sources.json, a
	// conflicting or relative path option, or another configuration
	// failure.
	ErrInvalidConfig = errors.New("invalid vault configuration")
	// ErrNotLocalVault reports a selected vault whose kind is sync or remote.
	ErrNotLocalVault = errors.New("selected vault is not a local vault")
	// ErrVaultLocked reports the presence of the data directory's lock flag
	// (or a failure to check it).
	ErrVaultLocked = errors.New("vault session is locked")
	// ErrBuiltIn reports an attempt to configure or override a built-in
	// vault name.
	ErrBuiltIn = errors.New("built-in vault name")
	// ErrKey means no usable master key was found for the vault.
	ErrKey = errors.New("local master key unavailable")
	// ErrInvalidEnvKey identifies an explicitly set but malformed override.
	ErrInvalidEnvKey = errors.New("invalid local master key environment variable")
	// ErrKeyExists means the keyring already holds a key for the vault's
	// store id. Create never replaces an existing entry.
	ErrKeyExists = errors.New("a master key already exists for this vault")
	// ErrRollbackFailed reports that vault creation failed and removing the
	// newly created vault file or closing the new store also failed.
	ErrRollbackFailed = errors.New("new local vault rollback failed")
	// ErrKeyringUnavailable reports that the keyring backend could not be
	// opened or accessed. It is paired with ErrKey for callers that only
	// check ErrKey, while status can distinguish it from a missing entry.
	ErrKeyringUnavailable = errors.New("keyring backend unavailable")
)

// safeError exposes fixed message text while keeping the sentinels and
// cause reachable through Unwrap.
type safeError struct {
	sentinels []error
	msg       string
	cause     error
}

func (e *safeError) Error() string {
	if e.msg != "" {
		return e.msg
	}
	if len(e.sentinels) > 0 {
		return e.sentinels[0].Error()
	}
	return "local vault error"
}

func (e *safeError) Unwrap() []error {
	out := make([]error, 0, len(e.sentinels)+1)
	out = append(out, e.sentinels...)
	if e.cause != nil {
		out = append(out, e.cause)
	}
	return out
}

func errf(msg string, cause error, sentinels ...error) error {
	if msg == "" && cause == nil && len(sentinels) == 1 {
		return sentinels[0]
	}
	return &safeError{sentinels: sentinels, msg: msg, cause: cause}
}

// Options selects a vault and configures environment and keyring lookups.
// The zero value uses os.LookupEnv, the OS keyring and the default home.
type Options struct {
	// LookupEnv reads environment variables; nil uses os.LookupEnv.
	LookupEnv func(string) (string, bool)
	// Keyring overrides the store selected by KEYREF_KEYRING_DIR. A caller
	// that supplies one is responsible for its read-only behaviour.
	Keyring SecretStore
	// Home overrides the keyref data directory. Empty resolves via
	// DefaultHome.
	Home string
	// Vault selects a named vault (the equivalent of --vault). It is
	// mutually exclusive with VaultPath.
	Vault string
	// VaultPath selects an explicit local vault file without consulting
	// sources.json. It must be absolute.
	VaultPath string
	// AllowLocked bypasses the <home>/locked check for diagnostic callers.
	// All normal open paths fail closed when the flag is present.
	AllowLocked bool
}

func (o Options) lookup() func(string) (string, bool) {
	if o.LookupEnv != nil {
		return o.LookupEnv
	}
	return os.LookupEnv
}

// Reason describes how a Location was chosen.
type Reason string

const (
	// ReasonExplicitPath is an Options.VaultPath selection.
	ReasonExplicitPath Reason = "explicit vault path"
	// ReasonVault is an Options.Vault selection.
	ReasonVault Reason = "vault option"
	// ReasonEnv is a KEYREF_VAULT selection.
	ReasonEnv Reason = EnvVault
	// ReasonConfigured is a saved default from sources.json.
	ReasonConfigured Reason = "sources.json"
	// ReasonBuiltinLocal is the built-in local default.
	ReasonBuiltinLocal Reason = "built-in local default"
)

// Location is a resolved local vault path. Name is empty for an explicit
// VaultPath selection.
type Location struct {
	Name   string
	Path   string
	Home   string
	Reason Reason
}

// DefaultHome returns the keyref data directory without touching the
// filesystem: KEYREF_HOME when set, else <os.UserConfigDir()>/keyref.
func DefaultHome(lookup func(string) (string, bool)) (string, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if dir, ok := lookup(EnvHome); ok && dir != "" {
		return dir, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", errf("could not determine the user configuration directory", err, ErrInvalidConfig)
	}
	return filepath.Join(base, "keyref"), nil
}

func resolveHome(opts Options) (string, error) {
	if opts.Home != "" {
		return opts.Home, nil
	}
	return DefaultHome(opts.lookup())
}

// ResolvePath resolves a local vault path without touching the
// filesystem. Precedence is Options.VaultPath (mutually exclusive with
// Options.Vault), then Options.Vault, KEYREF_VAULT, the saved default in
// sources.json, then the built-in local vault at <home>/local.db. A
// non-local selection fails closed with ErrNotLocalVault, and a corrupt
// sources.json fails closed with ErrInvalidConfig.
func ResolvePath(opts Options) (Location, error) {
	home, err := resolveHome(opts)
	if err != nil {
		return Location{}, err
	}
	vault := strings.TrimSpace(opts.Vault)
	if opts.VaultPath != "" && vault != "" {
		return Location{}, errf("a vault name and an explicit vault path are mutually exclusive", nil, ErrInvalidConfig)
	}
	if opts.VaultPath != "" {
		if !filepath.IsAbs(opts.VaultPath) {
			return Location{}, errf("explicit vault path must be absolute", nil, ErrInvalidConfig)
		}
		return Location{Path: opts.VaultPath, Home: home, Reason: ReasonExplicitPath}, nil
	}
	sources, err := LoadSources(home)
	if err != nil {
		return Location{}, err
	}
	name := vault
	reason := ReasonVault
	if name == "" {
		if env := strings.TrimSpace(envValue(opts.lookup(), EnvVault)); env != "" {
			name = env
			reason = ReasonEnv
		}
	}
	if name == "" {
		if sources.HasDefault {
			name = sources.Default
			reason = ReasonConfigured
		} else {
			return localLocation(home, LocalName, sources.Entries[LocalName], ReasonBuiltinLocal)
		}
	}
	entry, ok := sources.Entries[name]
	if !ok {
		return Location{}, errf("unknown vault", nil, ErrUnknownVault)
	}
	return localLocation(home, name, entry, reason)
}

func envValue(lookup func(string) (string, bool), key string) string {
	v, _ := lookup(key)
	return v
}

func localLocation(home, name string, entry Entry, reason Reason) (Location, error) {
	if entry.Kind != KindLocal {
		return Location{}, errf("selected vault is not a local vault", nil, ErrNotLocalVault)
	}
	if entry.Path == "" || !filepath.IsAbs(entry.Path) {
		return Location{}, errf("local vault has no usable path", nil, ErrInvalidConfig)
	}
	return Location{Name: name, Path: entry.Path, Home: home, Reason: reason}, nil
}

// Key returns the 32-byte master key for an existing vault at vaultPath.
// An explicitly set KEYREF_LOCAL_MASTER always wins; an empty or malformed
// value is an error, never a silent fall back to a different key. The
// caller wipes the returned slice.
//
// When the environment does not provide a key, Key reads the vault's store
// id and fetches service "keyref", user "local-master-<store id>" from the
// keyring. Keyring lookup is strictly read-only. A locked session fails
// closed unless Options.AllowLocked is set.
func Key(opts Options, vaultPath string) ([]byte, error) {
	if err := checkSessionLock(opts); err != nil {
		return nil, err
	}
	lookup := opts.lookup()
	if encoded, present := lookup(EnvMaster); present {
		key, err := decodeKey(encoded)
		if err != nil {
			return nil, errf(fmt.Sprintf("%s must be the standard base64 encoding of 32 random bytes", EnvMaster), nil, ErrKey)
		}
		return key, nil
	}
	id, err := local.ReadStoreID(vaultPath)
	if err != nil {
		return nil, errf("could not read the vault's store id", err, ErrKey)
	}
	ks, err := OpenKeyring(opts, true)
	if err != nil {
		return nil, errf("could not open the keyring", err, ErrKey, ErrKeyringUnavailable)
	}
	encoded, err := ks.Get(keyringService, keyringPrefix+id)
	if err != nil {
		if errors.Is(err, ErrKeyringNotFound) {
			return nil, errf(fmt.Sprintf("no keyring entry for this vault; set %s", EnvMaster), nil, ErrKey)
		}
		return nil, errf("could not read the keyring", err, ErrKey, ErrKeyringUnavailable)
	}
	key, err := decodeKey(encoded)
	if err != nil {
		return nil, errf("the keyring entry for this vault is malformed", nil, ErrKey)
	}
	return key, nil
}

// KeySource reports where an existing vault's master key comes from,
// without returning any key material: EnvMaster when the environment
// provides a valid key, "keyring" when the keyring holds the vault's
// entry, ErrKey when neither does. A malformed override returns
// ErrInvalidEnvKey. Keyring lookup is strictly read-only.
func KeySource(opts Options, vaultPath string) (string, error) {
	lookup := opts.lookup()
	if encoded, present := lookup(EnvMaster); present {
		key, err := decodeKey(encoded)
		if err != nil {
			return "", errf(fmt.Sprintf("%s is empty or invalid; it must be standard base64 encoding of 32 bytes", EnvMaster), nil, ErrInvalidEnvKey)
		}
		wipeKey(key)
		return EnvMaster, nil
	}
	id, err := local.ReadStoreID(vaultPath)
	if err != nil {
		return "", errf("could not read the vault's store id", err, ErrKey)
	}
	ks, err := OpenKeyring(opts, true)
	if err != nil {
		return "", errf("could not open the keyring", err, ErrKey, ErrKeyringUnavailable)
	}
	if _, err := ks.Get(keyringService, keyringPrefix+id); err != nil {
		if errors.Is(err, ErrKeyringNotFound) {
			return "", errf("no keyring entry for this vault", nil, ErrKey)
		}
		return "", errf("could not read the OS keyring", err, ErrKey, ErrKeyringUnavailable)
	}
	return "keyring", nil
}

// Create provisions a new local vault at the location ResolvePath picks.
// A fresh master key is generated, or KEYREF_LOCAL_MASTER is used (which
// is never copied into the keyring). The vault file is created
// exclusively, and only after that succeeds is the key written to the
// keyring under the vault's store id. The keyring entry is never
// overwritten; if writing it fails, the fresh vault file is removed
// again. The master key is wiped before Create returns.
func Create(opts Options) (*local.Store, Location, error) {
	if err := checkSessionLock(opts); err != nil {
		return nil, Location{}, err
	}
	loc, err := ResolvePath(opts)
	if err != nil {
		return nil, Location{}, err
	}
	vault, err := CreateAt(opts, loc)
	if err != nil {
		return nil, loc, err
	}
	return vault, loc, nil
}

// CreateAt provisions a new local vault at an already resolved location.
func CreateAt(opts Options, loc Location) (*local.Store, error) {
	if err := checkLocationLock(opts, loc); err != nil {
		return nil, err
	}
	if loc.Path == "" || !filepath.IsAbs(loc.Path) {
		return nil, errf("vault path must be absolute", nil, ErrInvalidConfig)
	}
	key, fromEnv, err := provisionKey(opts.lookup())
	if err != nil {
		return nil, err
	}
	defer wipeKey(key)
	vault, err := local.Create(loc.Path, key)
	if err != nil {
		return nil, err
	}
	if fromEnv {
		return vault, nil
	}
	ks, err := OpenKeyring(opts, false)
	if err != nil {
		primary := errf("could not open the keyring", err, ErrKey)
		if rbErr := rollbackNewVault(vault, loc.Path); rbErr != nil {
			return nil, rollbackFailure(primary, rbErr)
		}
		return nil, primary
	}
	if err := storeKey(ks, vault.StoreID(), key); err != nil {
		if rbErr := rollbackNewVault(vault, loc.Path); rbErr != nil {
			return nil, rollbackFailure(err, rbErr)
		}
		return nil, err
	}
	return vault, nil
}

// rollbackNewVault closes the new store and removes the new vault file. It
// returns the combined cleanup failure, or nil when cleanup succeeded.
func rollbackNewVault(vault *local.Store, path string) error {
	var errs []error
	if err := vault.Close(); err != nil {
		errs = append(errs, err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// rollbackFailure keeps the original keyring failure in the error chain
// (so errors.Is still finds ErrKey/ErrKeyExists) while surfacing that
// cleanup of the new vault also failed. The printed text is fixed and
// never includes secret material or raw filesystem/database errors.
func rollbackFailure(primary, rollback error) error {
	return &safeError{
		sentinels: []error{ErrRollbackFailed},
		msg:       primary.Error() + "; rollback of the new vault failed",
		cause:     errors.Join(primary, rollback),
	}
}

// provisionKey returns the master key for a new vault. The bool reports
// whether it came from the environment (and must not be stored).
func provisionKey(lookup func(string) (string, bool)) ([]byte, bool, error) {
	if encoded, present := lookup(EnvMaster); present {
		key, err := decodeKey(encoded)
		if err != nil {
			return nil, true, errf(fmt.Sprintf("%s must be the standard base64 encoding of 32 random bytes", EnvMaster), nil, ErrKey)
		}
		return key, true, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		wipeKey(key)
		return nil, false, errf("could not generate a master key", err, ErrKey)
	}
	return key, false, nil
}

// storeKey writes a new vault's key under its store id. An existing
// entry is an error, never a replacement.
func storeKey(ks SecretStore, storeID string, key []byte) error {
	user := keyringPrefix + storeID
	_, err := ks.Get(keyringService, user)
	switch {
	case err == nil:
		return errf("a master key already exists for this vault; refusing to overwrite it", nil, ErrKeyExists)
	case errors.Is(err, ErrKeyringNotFound):
		// Absent; safe to store.
	default:
		return errf("could not verify the keyring entry", err, ErrKey)
	}
	if err := ks.Set(keyringService, user, base64.StdEncoding.EncodeToString(key)); err != nil {
		return errf(fmt.Sprintf("could not store the key in the keyring; set %s instead", EnvMaster), err, ErrKey)
	}
	return nil
}

// Open opens an existing local vault writable, retaining schema and
// metadata migration. The master key is wiped before Open returns. The
// session lock check fails closed unless Options.AllowLocked is set.
func Open(opts Options) (*local.Store, error) {
	return openStore(opts, false)
}

// OpenReadOnly opens an existing local vault strictly read-only without
// migrating schema or metadata and without creating keyring directories or
// changing permissions. The master key is wiped before OpenReadOnly
// returns. The session lock check fails closed unless Options.AllowLocked
// is set.
func OpenReadOnly(opts Options) (*local.Store, error) {
	return openStore(opts, true)
}

func openStore(opts Options, readOnly bool) (*local.Store, error) {
	loc, err := ResolvePath(opts)
	if err != nil {
		return nil, err
	}
	if !opts.AllowLocked {
		if err := checkLock(loc.Home); err != nil {
			return nil, err
		}
	}
	key, err := Key(opts, loc.Path)
	if err != nil {
		return nil, err
	}
	defer wipeKey(key)
	if readOnly {
		return local.OpenReadOnly(loc.Path, key)
	}
	return local.Open(loc.Path, key)
}

// IsLocked reports whether the session lock flag at <home>/locked exists.
// It uses os.Lstat so any entry, including a symlink or dangling symlink,
// counts as locked. Every error other than a clean missing flag fails
// closed.
func IsLocked(home string) bool {
	_, err := os.Lstat(filepath.Join(home, LockFileName))
	if err == nil {
		return true
	}
	return !errors.Is(err, os.ErrNotExist)
}

func checkLock(home string) error {
	if IsLocked(home) {
		return ErrVaultLocked
	}
	return nil
}

func checkSessionLock(opts Options) error {
	if opts.AllowLocked {
		return nil
	}
	home, err := resolveHome(opts)
	if err != nil {
		return err
	}
	return checkLock(home)
}

func checkLocationLock(opts Options, loc Location) error {
	if opts.AllowLocked {
		return nil
	}
	if loc.Home != "" {
		return checkLock(loc.Home)
	}
	return checkSessionLock(opts)
}

// UseSecret opens the local vault read-only, runs fn with the decrypted
// value of ref, and closes the vault. The plaintext buffer is wiped when
// fn returns, and the master key is wiped as soon as the vault opens.
func UseSecret(ctx context.Context, opts Options, ref string, fn func(value []byte) error) error {
	vault, err := OpenReadOnly(opts)
	if err != nil {
		return err
	}
	defer vault.Close()
	return vault.Use(ctx, ref, fn)
}

// UseLogin opens the local vault read-only, runs fn with the decrypted
// username and password of ref, and closes the vault. The plaintext
// buffers are wiped when fn returns, and the master key is wiped as soon
// as the vault opens.
func UseLogin(ctx context.Context, opts Options, ref string, fn func(username, password []byte) error) error {
	vault, err := OpenReadOnly(opts)
	if err != nil {
		return err
	}
	defer vault.Close()
	return vault.UseLogin(ctx, ref, fn)
}

func decodeKey(encoded string) ([]byte, error) {
	if len(encoded) != base64.StdEncoding.EncodedLen(32) {
		return nil, ErrKey
	}
	key := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
	n, err := base64.StdEncoding.Strict().Decode(key, []byte(encoded))
	if err != nil || n != 32 {
		wipeKey(key)
		return nil, ErrKey
	}
	return key[:n], nil
}

func wipeKey(key []byte) {
	keycrypto.WipeKey(key)
}
