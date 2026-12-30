// Package vault provides a strictly read-only, unified interface for
// resolving, inspecting, and reading credentials from keyref CLI local
// vaults (including named local vaults in sources.json) and GitHub account
// remote vaults.
//
// Read-only guarantees:
//   - Never creates or modifies sources.json, server.conf, SQLite files,
//     keyring directories/entries, or lock files.
//   - Never performs /dev/tty interactive confirmation.
//   - Enforces <home>/locked fail-closed for both local and remote vaults.
//   - Fails explicitly with ErrSyncUnsupported for the frozen sync vault.
//   - Wipes sensitive byte slices before returning and emits fixed safe errors.
package vault

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lidessen/keyref/lib/exec"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/localvault"
)

// Kind identifies the backend behind a vault name.
type Kind = localvault.Kind

const (
	// KindLocal is an offline SQLite vault (built-in or named in sources.json).
	KindLocal = localvault.KindLocal
	// KindRemote is the GitHub-authenticated account vault.
	KindRemote = localvault.KindRemote
	// KindSync is the frozen paired owner vault (unsupported by this package).
	KindSync = localvault.KindSync
)

// Reason describes how a Location was selected.
type Reason = localvault.Reason

const (
	// ReasonExplicitPath is an Options.VaultPath selection.
	ReasonExplicitPath = localvault.ReasonExplicitPath
	// ReasonVault is an Options.Vault selection.
	ReasonVault = localvault.ReasonVault
	// ReasonEnv is a KEYREF_VAULT selection.
	ReasonEnv = localvault.ReasonEnv
	// ReasonConfigured is a saved default from sources.json.
	ReasonConfigured = localvault.ReasonConfigured
	// ReasonBuiltinLocal is the built-in local default.
	ReasonBuiltinLocal = localvault.ReasonBuiltinLocal
)

// Environment variables honored by this package.
const (
	EnvHome       = localvault.EnvHome
	EnvVault      = localvault.EnvVault
	EnvMaster     = localvault.EnvMaster
	EnvKeyringDir = localvault.EnvKeyringDir
	EnvServer     = "KEYREF_SERVER"

	// DefaultOrigin is the compiled-in default remote server origin,
	// matching cli/internal/config.DefaultOrigin.
	DefaultOrigin = "https://sync.example"
)

// Exported sentinel errors carry fixed safe messages and never include
// keys, tokens, plaintext secrets, or raw untrusted response bodies.
var (
	ErrUnknownVault       = localvault.ErrUnknownVault
	ErrInvalidConfig      = localvault.ErrInvalidConfig
	ErrVaultLocked        = localvault.ErrVaultLocked
	ErrKey                = localvault.ErrKey
	ErrInvalidEnvKey      = localvault.ErrInvalidEnvKey
	ErrKeyringUnavailable = localvault.ErrKeyringUnavailable

	// ErrSyncUnsupported reports selection of the frozen paired sync vault.
	ErrSyncUnsupported = errors.New("sync vault is not supported")
	// ErrInvalidOrigin reports a missing, malformed, or insecure remote origin.
	ErrInvalidOrigin = errors.New("configure an HTTPS server origin with keyref server set")
	// ErrRemoteNotSignedIn reports that no remote session exists in the keyring.
	ErrRemoteNotSignedIn = errors.New("sign in with keyref remote login")
	// ErrRemoteSessionInvalid reports a malformed remote session in the keyring.
	ErrRemoteSessionInvalid = errors.New("remote login state is invalid; sign in with keyref remote login")
	// ErrRemoteSessionExpired reports an expired or HTTP 401 remote session.
	ErrRemoteSessionExpired = errors.New("remote session expired; sign in with keyref remote login")
	// ErrRemoteUnreachable reports that the remote server could not be reached.
	ErrRemoteUnreachable = errors.New("could not reach remote server")
	// ErrRemoteInvalidItem reports a remote item that failed ID, ref, size, or AEAD checks.
	ErrRemoteInvalidItem = errors.New("could not authenticate remote entry")
	// ErrRemoteFailed reports an unexpected HTTP status or invalid response from the remote server.
	ErrRemoteFailed = errors.New("remote request failed")
)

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
	return "vault error"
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

// Options selects a vault and configures environment, keyring, and HTTP
// lookups. The zero value uses os.LookupEnv, the default home, the OS
// keyring (or KEYREF_KEYRING_DIR), and a redirect-disabled HTTP client.
type Options struct {
	// LookupEnv reads environment variables; nil uses os.LookupEnv.
	LookupEnv func(string) (string, bool)
	// Keyring overrides the secret store selected by KEYREF_KEYRING_DIR.
	// Callers supplying one are responsible for its read-only behavior.
	Keyring localvault.SecretStore
	// Home overrides the keyref data directory. Empty resolves via
	// localvault.DefaultHome.
	Home string
	// Vault selects a named vault (equivalent to --vault). Mutually
	// exclusive with VaultPath.
	Vault string
	// VaultPath selects an explicit local vault file without consulting
	// sources.json. It must be absolute.
	VaultPath string
	// HTTPClient optionally overrides the HTTP transport used for remote
	// vaults. Redirects are always disabled and a default timeout is applied
	// on a shallow copy; the caller's client is never mutated.
	HTTPClient *http.Client
}

func (o Options) lookup() func(string) (string, bool) {
	if o.LookupEnv != nil {
		return o.LookupEnv
	}
	return os.LookupEnv
}

// Location is a resolved vault selection produced without opening SQLite,
// reading the keyring, or contacting the network.
type Location struct {
	Home   string
	Name   string
	Kind   Kind
	Path   string
	Origin string
	Reason Reason
}

func (loc Location) localOpenOptions(opts Options) localvault.Options {
	return localvault.Options{
		LookupEnv: opts.LookupEnv,
		Keyring:   opts.Keyring,
		Home:      loc.Home,
		VaultPath: loc.Path,
	}
}

// Status is a strictly read-only diagnostic snapshot of a vault. It never
// contains master keys, session tokens, or secret values.
type Status struct {
	Home      string    `json:"home"`
	Vault     string    `json:"vault,omitempty"`
	Kind      Kind      `json:"kind,omitempty"`
	Path      string    `json:"path,omitempty"`
	Origin    string    `json:"origin,omitempty"`
	Reason    Reason    `json:"reason,omitempty"`
	Locked    bool      `json:"locked"`
	Ready     bool      `json:"ready"`
	KeySource string    `json:"key_source,omitempty"`
	Session   string    `json:"session,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
	Error     string    `json:"error,omitempty"`
}

func resolveHome(opts Options) (string, error) {
	if opts.Home != "" {
		return opts.Home, nil
	}
	return localvault.DefaultHome(opts.lookup())
}

// Resolve selects a vault strictly read-only without opening SQLite,
// reading the keyring, or contacting the network.
//
// Precedence matches localvault:
//
//	Options.VaultPath > Options.Vault > KEYREF_VAULT > sources.json default > built-in local
//
// Selecting the frozen sync vault returns ErrSyncUnsupported with no fallback.
func Resolve(opts Options) (Location, error) {
	home, err := resolveHome(opts)
	if err != nil {
		return Location{}, err
	}
	vaultName := strings.TrimSpace(opts.Vault)
	if opts.VaultPath != "" && vaultName != "" {
		return Location{}, errf("a vault name and an explicit vault path are mutually exclusive", nil, ErrInvalidConfig)
	}
	if opts.VaultPath != "" {
		if !filepath.IsAbs(opts.VaultPath) {
			return Location{}, errf("explicit vault path must be absolute", nil, ErrInvalidConfig)
		}
		return Location{
			Home:   home,
			Kind:   KindLocal,
			Path:   opts.VaultPath,
			Reason: ReasonExplicitPath,
		}, nil
	}
	sources, err := localvault.LoadSources(home)
	if err != nil {
		return Location{}, err
	}
	name := vaultName
	reason := ReasonVault
	if name == "" {
		if env, _ := opts.lookup()(EnvVault); strings.TrimSpace(env) != "" {
			name = strings.TrimSpace(env)
			reason = ReasonEnv
		}
	}
	if name == "" {
		if sources.HasDefault {
			name = sources.Default
			reason = ReasonConfigured
		} else {
			name = localvault.LocalName
			reason = ReasonBuiltinLocal
		}
	}
	entry, ok := sources.Entries[name]
	if !ok {
		return Location{}, errf("unknown vault", nil, ErrUnknownVault)
	}
	switch entry.Kind {
	case KindLocal:
		if !filepath.IsAbs(entry.Path) {
			return Location{}, errf("local vault has no usable path", nil, ErrInvalidConfig)
		}
		return Location{
			Home:   home,
			Name:   name,
			Kind:   KindLocal,
			Path:   entry.Path,
			Reason: reason,
		}, nil
	case KindSync:
		return Location{}, ErrSyncUnsupported
	case KindRemote:
		origin, err := resolveOrigin(opts.lookup(), home)
		if err != nil {
			return Location{}, err
		}
		return Location{
			Home:   home,
			Name:   name,
			Kind:   KindRemote,
			Origin: origin,
			Reason: reason,
		}, nil
	default:
		return Location{}, errf("selected vault has an unsupported kind", nil, ErrInvalidConfig)
	}
}

// Inspect returns a read-only diagnostic snapshot of the selected vault's
// configuration, lock state, and readiness. Hard resolution errors (such as
// ErrSyncUnsupported, ErrUnknownVault, ErrInvalidConfig, or ErrInvalidOrigin)
// are returned alongside a partial Status; readiness failures (locked,
// missing store/key, missing/expired/unreachable remote session) are reported
// with Ready=false and a nil error.
func Inspect(ctx context.Context, opts Options) (Status, error) {
	home, homeErr := resolveHome(opts)
	status := Status{Home: home}
	if homeErr != nil {
		status.Error = homeErr.Error()
		return status, homeErr
	}
	status.Locked = localvault.IsLocked(home)

	opts.Home = home
	loc, err := Resolve(opts)
	if err != nil {
		status.Error = err.Error()
		if errors.Is(err, ErrSyncUnsupported) {
			status.Kind = KindSync
		}
		return status, err
	}
	status.Home = loc.Home
	status.Vault = loc.Name
	status.Kind = loc.Kind
	status.Path = loc.Path
	status.Origin = loc.Origin
	status.Reason = loc.Reason
	status.Locked = localvault.IsLocked(loc.Home)

	if status.Locked {
		status.Ready = false
		status.Error = ErrVaultLocked.Error()
		return status, nil
	}
	switch loc.Kind {
	case KindLocal:
		inspectLocal(opts, loc, &status)
	case KindRemote:
		inspectRemote(ctx, opts, loc, &status)
	default:
		status.Error = ErrInvalidConfig.Error()
		return status, errf("selected vault has an unsupported kind", nil, ErrInvalidConfig)
	}
	return status, nil
}

func inspectLocal(opts Options, loc Location, status *Status) {
	if _, err := os.Lstat(loc.Path); errors.Is(err, os.ErrNotExist) {
		status.Ready = false
		status.Error = local.ErrStoreNotFound.Error()
		return
	}
	lvOpts := loc.localOpenOptions(opts)
	keySrc, err := localvault.KeySource(lvOpts, loc.Path)
	if err != nil {
		status.Ready = false
		status.Error = err.Error()
		return
	}
	status.KeySource = keySrc
	store, err := localvault.OpenReadOnly(lvOpts)
	if err != nil {
		status.Ready = false
		status.Error = err.Error()
		return
	}
	_ = store.Close()
	status.Ready = true
}

// Use resolves the configured vault, enforces the session lock fail-closed,
// reads ref strictly read-only, invokes fn with the decrypted secret bytes,
// and wipes all sensitive buffers before returning.
//
// For local vaults, plain refs yield the item's value (secret value, login
// password, or SSH secret; passkeys return local.ErrPasskeyRefused), and
// REF.username / REF.password yield the corresponding login field (non-login
// items return local.ErrNotLogin).
//
// For remote vaults, ref must satisfy local.ValidRef (field suffixes such as
// .username and .password return local.ErrInvalidRef), and only secret items
// are supported. No /dev/tty confirmation is performed.
func Use(ctx context.Context, opts Options, ref string, fn func(value []byte) error) error {
	if fn == nil {
		return errf("callback is required", nil, ErrInvalidConfig)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	loc, err := Resolve(opts)
	if err != nil {
		return err
	}
	if localvault.IsLocked(loc.Home) {
		return ErrVaultLocked
	}
	deliver := func(value []byte) error {
		if localvault.IsLocked(loc.Home) {
			return ErrVaultLocked
		}
		return fn(value)
	}
	switch loc.Kind {
	case KindLocal:
		return useLocal(ctx, loc.localOpenOptions(opts), ref, deliver)
	case KindRemote:
		return useRemote(ctx, opts, loc, ref, deliver)
	case KindSync:
		return ErrSyncUnsupported
	default:
		return errf("selected vault has an unsupported kind", nil, ErrInvalidConfig)
	}
}

func useLocal(ctx context.Context, opts localvault.Options, ref string, fn func(value []byte) error) error {
	store, err := localvault.OpenReadOnly(opts)
	if err != nil {
		return err
	}
	defer store.Close()

	base, field, isField := exec.SplitRefField(ref)
	if isField {
		return store.UseLogin(ctx, base, func(username, password []byte) error {
			if field == "username" {
				return fn(username)
			}
			return fn(password)
		})
	}
	return store.Use(ctx, ref, fn)
}
