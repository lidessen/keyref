package localvault

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/zalando/go-keyring"
)

// ErrKeyringNotFound reports that no secret exists for the (service, user)
// pair. ErrNotFound is an alias kept for callers that use the shorter name.
var (
	ErrKeyringNotFound = errors.New("keyring: secret not found")
	ErrNotFound        = ErrKeyringNotFound
	// ErrReadOnly reports a write attempt on a read-only DirStore.
	ErrReadOnly = errors.New("keyring: dir store is read-only")
)

// SecretStore is the pluggable secret-storage interface
// (docs/protocol.md §11.4). Secrets are opaque strings; callers encode
// binary key material (for example as base64) before storing it.
type SecretStore interface {
	Set(service, user, secret string) error
	Get(service, user string) (string, error)
	Delete(service, user string) error
}

// OSKeyring is the production SecretStore backed by the operating-system
// keyring: macOS Keychain via /usr/bin/security, Linux Secret Service via
// D-Bus. Neither path requires CGO (docs/protocol.md §4).
type OSKeyring struct{}

// NewOSKeyring returns the operating-system keyring store.
func NewOSKeyring() *OSKeyring { return &OSKeyring{} }

// Set stores secret for (service, user).
func (OSKeyring) Set(service, user, secret string) error { return keyring.Set(service, user, secret) }

// Get returns the secret stored for (service, user), ErrKeyringNotFound if
// none.
func (OSKeyring) Get(service, user string) (string, error) {
	v, err := keyring.Get(service, user)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrKeyringNotFound
	}
	return v, err
}

// Delete removes the secret stored for (service, user), ErrKeyringNotFound
// if none.
func (OSKeyring) Delete(service, user string) error {
	err := keyring.Delete(service, user)
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrKeyringNotFound
	}
	return err
}

// DirStore is a filesystem SecretStore used by tests, e2e runs and
// headless installations (docs/protocol.md §11.4). Secrets live in a
// 0700 directory as 0600 files whose names are the SHA-256 of service and
// user, so secret material never influences a path and path traversal is
// impossible.
//
// It is not a production store: anything running as the same user can
// read it. That boundary is B1/B2 in the threat model (design §4.2).
type DirStore struct {
	root     string
	readOnly bool
}

// NewDirStore creates (or reuses) the secret directory at root with mode
// 0700, matching the CLI data-directory permission of design §6.5.
func NewDirStore(root string) (*DirStore, error) {
	if root == "" {
		return nil, errors.New("keyring: dir store requires a root directory")
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("keyring: create dir store: %w", err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return nil, fmt.Errorf("keyring: chmod dir store: %w", err)
	}
	return &DirStore{root: root}, nil
}

// OpenDirStoreReadOnly returns a DirStore that never creates directories,
// changes permissions, or writes files.
func OpenDirStoreReadOnly(root string) (*DirStore, error) {
	if root == "" {
		return nil, errors.New("keyring: dir store requires a root directory")
	}
	return &DirStore{root: root, readOnly: true}, nil
}

func (d *DirStore) path(service, user string) string {
	h := sha256.Sum256([]byte(service + "\x00" + user))
	return filepath.Join(d.root, hex.EncodeToString(h[:]))
}

// Set stores secret for (service, user) as a 0600 file.
func (d *DirStore) Set(service, user, secret string) error {
	if d.readOnly {
		return ErrReadOnly
	}
	p := d.path(service, user)
	if err := os.WriteFile(p, []byte(secret), 0o600); err != nil {
		return fmt.Errorf("keyring: dir store write: %w", err)
	}
	return os.Chmod(p, 0o600)
}

// Get returns the secret stored for (service, user), ErrKeyringNotFound if
// none.
func (d *DirStore) Get(service, user string) (string, error) {
	b, err := os.ReadFile(d.path(service, user))
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrKeyringNotFound
	}
	if err != nil {
		return "", fmt.Errorf("keyring: dir store read: %w", err)
	}
	return string(b), nil
}

// Delete removes the secret stored for (service, user), ErrKeyringNotFound
// if none.
func (d *DirStore) Delete(service, user string) error {
	if d.readOnly {
		return ErrReadOnly
	}
	err := os.Remove(d.path(service, user))
	if errors.Is(err, os.ErrNotExist) {
		return ErrKeyringNotFound
	}
	if err != nil {
		return fmt.Errorf("keyring: dir store delete: %w", err)
	}
	return nil
}

// Root returns the directory backing the store (test helper).
func (d *DirStore) Root() string { return d.root }

// OpenKeyring selects the secret store for opts. A non-nil opts.Keyring
// wins; otherwise KEYREF_KEYRING_DIR selects a DirStore and any other
// configuration selects OSKeyring. Read-only callers get a read-only
// DirStore, so lookup never creates directories or changes permissions.
func OpenKeyring(opts Options, readOnly bool) (SecretStore, error) {
	if opts.Keyring != nil {
		return opts.Keyring, nil
	}
	if dir, ok := opts.lookup()(EnvKeyringDir); ok && dir != "" {
		if readOnly {
			return OpenDirStoreReadOnly(dir)
		}
		return NewDirStore(dir)
	}
	return OSKeyring{}, nil
}

// ensure interface satisfaction.
var _ SecretStore = (*DirStore)(nil)
var _ SecretStore = (*OSKeyring)(nil)
