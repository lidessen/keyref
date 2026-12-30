package vault

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/localvault"
	keycrypto "github.com/lidessen/keyref/proto/crypto"
	"github.com/lidessen/keyref/proto/remote"
)

const (
	serverFileName       = "server.conf"
	remoteKeyringService = "keyref-remote"
	defaultHTTPTimeout   = 15 * time.Second
	statusCheckTimeout   = 5 * time.Second
	aesGCMOverhead       = 12 + 16 // nonce (12) + GCM tag (16)
)

// resolveOrigin resolves and normalizes the remote vault origin with
// precedence KEYREF_SERVER > <home>/server.conf > DefaultOrigin.
func resolveOrigin(lookup func(string) (string, bool), home string) (string, error) {
	if v, _ := lookup(EnvServer); strings.TrimSpace(v) != "" {
		return normalizeOrigin(strings.TrimSpace(v))
	}
	raw, err := os.ReadFile(filepath.Join(home, serverFileName))
	if err == nil {
		if v := strings.TrimSpace(string(raw)); v != "" {
			return normalizeOrigin(v)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", errf("could not read server.conf", err, ErrInvalidConfig)
	}
	return normalizeOrigin(DefaultOrigin)
}

// normalizeOrigin matches cli/cmd/keyref/remote.go byte-for-byte.
func normalizeOrigin(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"))) {
		return "", ErrInvalidOrigin
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), nil
}

func remoteKeyringSlot(origin, home string) string {
	return origin + "|" + filepath.Clean(home)
}

func validRemoteSession(s remote.Session) bool {
	decoded, err := hex.DecodeString(s.Token)
	defer keycrypto.WipeKey(decoded)
	return err == nil && len(decoded) == 32 && len(s.VaultKey) == 32
}

func loadRemoteSession(opts Options, loc Location) (remote.Session, error) {
	ks, err := localvault.OpenKeyring(opts.localVaultOptions(), true)
	if err != nil {
		return remote.Session{}, errf("could not access remote login in keyring", err, ErrKeyringUnavailable)
	}
	state, err := ks.Get(remoteKeyringService, remoteKeyringSlot(loc.Origin, loc.Home))
	if err != nil {
		if errors.Is(err, localvault.ErrKeyringNotFound) {
			return remote.Session{}, ErrRemoteNotSignedIn
		}
		return remote.Session{}, errf("could not access remote login in keyring", err, ErrKeyringUnavailable)
	}
	rawState := []byte(state)
	defer keycrypto.WipeKey(rawState)

	var session remote.Session
	if err := json.Unmarshal(rawState, &session); err != nil || !validRemoteSession(session) {
		keycrypto.WipeKey(session.VaultKey)
		return remote.Session{}, ErrRemoteSessionInvalid
	}
	return session, nil
}

func newRemoteHTTPClient(base *http.Client) *http.Client {
	var c http.Client
	if base != nil {
		c = *base
	}
	if c.Timeout == 0 {
		c.Timeout = defaultHTTPTimeout
	}
	// Never follow redirects, ensuring Authorization headers cannot leak.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func remoteGetJSON(ctx context.Context, client *http.Client, origin, token, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+remote.Path+path, nil)
	if err != nil {
		return errf("invalid remote request", nil, ErrRemoteFailed)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := client.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return ErrRemoteUnreachable
	}
	defer res.Body.Close()

	if res.StatusCode == http.StatusUnauthorized {
		return ErrRemoteSessionExpired
	}
	if res.StatusCode == http.StatusNotFound {
		return errf("remote entry not found", nil, local.ErrNotFound)
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return errf(fmt.Sprintf("remote server returned HTTP %d", res.StatusCode), nil, ErrRemoteFailed)
	}
	if out != nil {
		rd := json.NewDecoder(io.LimitReader(res.Body, remote.MaxBody))
		if err := rd.Decode(out); err != nil {
			return errf("invalid remote response", nil, ErrRemoteFailed)
		}
	}
	return nil
}

func checkSessionInfo(ctx context.Context, client *http.Client, origin, token string, now time.Time) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, statusCheckTimeout)
	defer cancel()

	var info remote.SessionInfo
	if err := remoteGetJSON(ctx, client, origin, token, "session", &info); err != nil {
		return time.Time{}, err
	}
	if info.ExpiresAt <= 0 {
		return time.Time{}, ErrRemoteSessionExpired
	}
	exp := time.UnixMilli(info.ExpiresAt).UTC()
	if !exp.After(now) {
		return time.Time{}, ErrRemoteSessionExpired
	}
	return exp, nil
}

func inspectRemote(ctx context.Context, opts Options, loc Location, status *Status) {
	if dir, hasDir := opts.lookup()(EnvKeyringDir); opts.Keyring == nil && hasDir && dir != "" {
		status.KeySource = EnvKeyringDir
	} else {
		status.KeySource = "keyring"
	}
	session, err := loadRemoteSession(opts, loc)
	if err != nil {
		switch {
		case errors.Is(err, ErrRemoteNotSignedIn):
			status.Session = "not_signed_in"
		case errors.Is(err, ErrRemoteSessionInvalid):
			status.Session = "invalid"
		default:
			status.Session = "unavailable"
		}
		status.Ready = false
		status.Error = err.Error()
		return
	}
	defer keycrypto.WipeKey(session.VaultKey)

	client := newRemoteHTTPClient(opts.HTTPClient)
	exp, err := checkSessionInfo(ctx, client, loc.Origin, session.Token, time.Now().UTC())
	switch {
	case err == nil:
		status.Session = "active"
		status.ExpiresAt = exp
		status.Ready = true
	case errors.Is(err, ErrRemoteSessionExpired):
		status.Session = "expired"
		status.Ready = false
		status.Error = err.Error()
	case errors.Is(err, ErrRemoteUnreachable), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		status.Session = "unreachable"
		status.Ready = false
		status.Error = err.Error()
	default:
		status.Session = "error"
		status.Ready = false
		status.Error = err.Error()
	}
}

func useRemote(ctx context.Context, opts Options, loc Location, ref string, fn func(value []byte) error) error {
	if !local.ValidRef(ref) {
		return errf("invalid remote ref", nil, local.ErrInvalidRef)
	}
	session, err := loadRemoteSession(opts, loc)
	if err != nil {
		return err
	}
	defer keycrypto.WipeKey(session.VaultKey)

	if err := ctx.Err(); err != nil {
		return err
	}
	expectedID := remote.ItemID(session.VaultKey, ref)
	client := newRemoteHTTPClient(opts.HTTPClient)

	var item remote.Item
	if err := remoteGetJSON(ctx, client, loc.Origin, session.Token, "items/"+expectedID, &item); err != nil {
		return err
	}
	defer keycrypto.WipeKey(item.Metadata)
	defer keycrypto.WipeKey(item.Value)

	if item.ID != expectedID {
		return ErrRemoteInvalidItem
	}
	if len(item.Metadata) < aesGCMOverhead || len(item.Metadata) > remote.MaxMetadata+aesGCMOverhead {
		return ErrRemoteInvalidItem
	}
	if len(item.Value) < aesGCMOverhead+1 || len(item.Value) > remote.MaxSecret+aesGCMOverhead {
		return ErrRemoteInvalidItem
	}

	cipherKey := remote.CipherKey(session.VaultKey)
	defer keycrypto.WipeKey(cipherKey)

	rawMeta, err := keycrypto.OpenBlob(cipherKey, remote.ItemAAD(item.ID, "meta"), item.Metadata)
	defer keycrypto.WipeKey(rawMeta)
	if err != nil || len(rawMeta) > remote.MaxMetadata {
		return ErrRemoteInvalidItem
	}
	var m remote.Metadata
	if err := json.Unmarshal(rawMeta, &m); err != nil ||
		!local.ValidRef(m.Ref) ||
		m.Ref != ref ||
		remote.ItemID(session.VaultKey, m.Ref) != item.ID {
		return ErrRemoteInvalidItem
	}

	value, err := keycrypto.OpenBlob(cipherKey, remote.ItemAAD(item.ID, "value"), item.Value)
	defer keycrypto.WipeKey(value)
	if err != nil || len(value) == 0 || len(value) > remote.MaxSecret || m.Size != len(value) {
		return ErrRemoteInvalidItem
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	return fn(value)
}
