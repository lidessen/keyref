package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lidessen/keyref/cli/internal/atomicfile"
	"github.com/lidessen/keyref/cli/internal/config"
	"github.com/lidessen/keyref/lib/exitcode"
	"github.com/lidessen/keyref/lib/local"
	"github.com/lidessen/keyref/lib/localvault"
	"github.com/lidessen/keyref/lib/passkey"
	keycrypto "github.com/lidessen/keyref/proto/crypto"
)

const (
	passkeyHostBinaryName = "keyref-passkey-host"
	passkeyHostName       = "dev.keyref.passkey"
	// Pinned extension ID derived from extensions/passkey/manifest.json "key".
	passkeyExtensionID = "hfcoigeheopfmhcijnhchenonofpjjgj"
	passkeyArmFileName = "passkey-arm.json"

	defaultPasskeyArmTTL = 60 * time.Second
	maxPasskeyArmTTL     = 5 * time.Minute

	maxNativeRequestSize  = 1 << 20 // 1 MiB (Chrome Native Messaging limit)
	maxNativeResponseSize = 1 << 20 // 1 MiB (Chrome Native Messaging limit)
	maxAllowCredentials   = 128
)

type passkeyArmRecord struct {
	V         int    `json:"v"`
	Token     string `json:"token"`
	RPID      string `json:"rp_id,omitempty"`
	Confirm   string `json:"confirm,omitempty"`
	ExpiresAt int64  `json:"expires_at"`
	CreatedAt int64  `json:"created_at"`
}

type nativePasskeyUser struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
}

type nativePasskeyRequest struct {
	Op                 string             `json:"op"`
	Origin             string             `json:"origin"`
	RPID               string             `json:"rpId,omitempty"`
	RPName             string             `json:"rpName,omitempty"`
	Challenge          string             `json:"challenge"`
	CrossOrigin        bool               `json:"crossOrigin,omitempty"`
	AllowCredentials   []string           `json:"allowCredentials,omitempty"`
	ExcludeCredentials []string           `json:"excludeCredentials,omitempty"`
	Algs               []int              `json:"algs,omitempty"`
	User               *nativePasskeyUser `json:"user,omitempty"`
}

type nativePasskeyResponse struct {
	OK         bool              `json:"ok"`
	Fallback   bool              `json:"fallback"`
	Reason     string            `json:"reason,omitempty"`
	Error      string            `json:"error,omitempty"`
	Op         string            `json:"op,omitempty"`
	Ref        string            `json:"ref,omitempty"`
	Credential *nativeCredential `json:"credential,omitempty"`
}

type nativeCredential struct {
	ID                      string                 `json:"id"`
	RawID                   string                 `json:"rawId"`
	Type                    string                 `json:"type"`
	AuthenticatorAttachment string                 `json:"authenticatorAttachment,omitempty"`
	Response                nativeCredentialDetail `json:"response"`
}

type nativeCredentialDetail struct {
	ClientDataJSON     string   `json:"clientDataJSON"`
	AuthenticatorData  string   `json:"authenticatorData"`
	AttestationObject  string   `json:"attestationObject,omitempty"`
	PublicKey          string   `json:"publicKey,omitempty"`
	PublicKeyAlgorithm int      `json:"publicKeyAlgorithm,omitempty"`
	Transports         []string `json:"transports,omitempty"`
	Signature          string   `json:"signature,omitempty"`
	UserHandle         *string  `json:"userHandle,omitempty"`
}

func nativeFallback(reason string) nativePasskeyResponse {
	return nativePasskeyResponse{
		OK:       false,
		Fallback: true,
		Reason:   reason,
	}
}

func nativeRejected(errorName, reason string) nativePasskeyResponse {
	return nativePasskeyResponse{
		OK:       false,
		Fallback: false,
		Reason:   reason,
		Error:    errorName,
	}
}

// passkeyHostOptions holds injectable host dependencies. Tests replace the
// confirmer and timeout; production uses the OS native dialog and a bounded
// wait.
type passkeyHostOptions struct {
	confirmer      passkeyConfirmer
	confirmTimeout time.Duration
	// disconnectCtx is cancelled when stdin reaches EOF (client aborted or
	// tab closed). The host derives a single ceremony context from it so
	// confirmation, arm consumption, credential commit, vault reopen, and
	// assertion signing all abort on disconnect.
	disconnectCtx context.Context
	// beforeCreateCommit is an optional test hook run right before
	// PutPasskey to simulate disconnect/cancellation before commit.
	beforeCreateCommit func()
}

func defaultPasskeyHostOptions() passkeyHostOptions {
	return passkeyHostOptions{
		confirmer:      osPasskeyConfirmer{},
		confirmTimeout: defaultPasskeyConfirmTimeout,
	}
}

var (
	errPasskeyLockedDuring    = errors.New("passkey vault locked during operation")
	errPasskeyConfirmNeeded   = errors.New("passkey confirmation required")
	errPasskeyIdentityChanged = errors.New("passkey credential identity changed during confirmation")
)

func isValidExtensionID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := range len(id) {
		c := id[i]
		if c < 'a' || c > 'p' {
			return false
		}
	}
	return true
}

// validatePasskeyHostArgs accepts either zero arguments (direct CLI/test
// invocation) or the single chrome-extension://<pinned-id>/ origin Chrome
// passes to Native Messaging hosts.
func validatePasskeyHostArgs(args []string, allowedExtID string) error {
	if len(args) == 0 {
		return nil
	}
	if len(args) > 1 {
		return errors.New("unexpected native host arguments")
	}
	expected := "chrome-extension://" + allowedExtID + "/"
	if args[0] != expected {
		return errors.New("unauthorized extension origin")
	}
	return nil
}

func readNativeMessage(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(lenBuf[:])
	if n == 0 || n > maxNativeRequestSize {
		return nil, fmt.Errorf("invalid native message size %d", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func writeNativeMessage(w io.Writer, msg any) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if len(raw) == 0 || len(raw) > maxNativeResponseSize {
		return fmt.Errorf("invalid native response size %d", len(raw))
	}
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(raw)))
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func decodeNativeRequest(raw []byte) (nativePasskeyRequest, error) {
	var req nativePasskeyRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return nativePasskeyRequest{}, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nativePasskeyRequest{}, errors.New("trailing JSON content")
	}
	return req, nil
}

// runPasskeyNativeHost executes one Native Messaging request/response cycle.
// It never writes non-framed output to stdout and exits after one request so
// each operation independently opens/closes its vault handle and purges memory.
func runPasskeyNativeHost(args []string, stdin io.Reader, stdout io.Writer) int {
	return runPasskeyNativeHostWithOptions(args, stdin, stdout, defaultPasskeyHostOptions())
}

func runPasskeyNativeHostWithOptions(args []string, stdin io.Reader, stdout io.Writer, opts passkeyHostOptions) int {
	if err := validatePasskeyHostArgs(args, passkeyExtensionID); err != nil {
		return exitcode.PolicyRejection
	}
	raw, err := readNativeMessage(stdin)
	if err != nil {
		return 1
	}
	// A native messaging port keeps stdin open until the extension
	// disconnects. Watch it so an aborted ceremony or closed tab cancels the
	// entire ceremony context (dialog, arm consumption, commit, reopen, sign).
	ceremonyCtx := context.Background()
	if f, ok := stdin.(*os.File); ok {
		disconnectCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		opts.disconnectCtx = disconnectCtx
		ceremonyCtx = disconnectCtx
		go func() {
			var b [1]byte
			_, _ = f.Read(b[:])
			cancel()
		}()
	}
	resp := handlePasskeyNativePayloadWithOptions(ceremonyCtx, raw, os.LookupEnv, opts)
	if opts.disconnectCtx != nil && opts.disconnectCtx.Err() != nil &&
		(resp.Reason == "confirm_cancelled" || resp.Reason == "ceremony_cancelled") {
		// The client already disconnected; emit nothing and exit cleanly.
		return 0
	}
	if err := writeNativeMessage(stdout, resp); err != nil {
		return 1
	}
	return 0
}

func handlePasskeyNativePayload(ctx context.Context, raw []byte, lookup func(string) (string, bool)) nativePasskeyResponse {
	return handlePasskeyNativePayloadWithOptions(ctx, raw, lookup, defaultPasskeyHostOptions())
}

func handlePasskeyNativePayloadWithOptions(ctx context.Context, raw []byte, lookup func(string) (string, bool), opts passkeyHostOptions) nativePasskeyResponse {
	home, err := localvault.DefaultHome(lookup)
	if err != nil {
		return nativeFallback("vault_unavailable")
	}
	return handlePasskeyNativePayloadForHomeWithOptions(ctx, raw, home, lookup, opts)
}

func handlePasskeyNativePayloadForHome(ctx context.Context, raw []byte, home string, lookup func(string) (string, bool)) nativePasskeyResponse {
	return handlePasskeyNativePayloadForHomeWithOptions(ctx, raw, home, lookup, defaultPasskeyHostOptions())
}

func isCeremonyCancelled(ctx context.Context, opts passkeyHostOptions) bool {
	return ctx.Err() != nil || (opts.disconnectCtx != nil && opts.disconnectCtx.Err() != nil)
}

func handlePasskeyNativePayloadForHomeWithOptions(ctx context.Context, raw []byte, home string, lookup func(string) (string, bool), hostOpts passkeyHostOptions) nativePasskeyResponse {
	ceremonyCtx := ctx
	if hostOpts.disconnectCtx != nil && hostOpts.disconnectCtx != ctx {
		if ctx.Done() == nil {
			ceremonyCtx = hostOpts.disconnectCtx
		} else {
			var cancel context.CancelFunc
			ceremonyCtx, cancel = mergeContexts(ctx, hostOpts.disconnectCtx)
			defer cancel()
		}
	}

	// Always fail closed immediately while `keyref lock` is active, before
	// inspecting the vault or touching any arm file.
	if localvault.IsLocked(home) {
		return nativeFallback("locked")
	}

	req, err := decodeNativeRequest(raw)
	if err != nil {
		return nativeFallback("invalid_request")
	}
	if req.CrossOrigin {
		return nativeFallback("cross_origin")
	}
	if req.Op != "get" && req.Op != "create" {
		return nativeFallback("invalid_request")
	}
	if req.Origin == "" || strings.TrimSpace(req.Origin) != req.Origin {
		return nativeFallback("invalid_request")
	}
	rpID := strings.ToLower(strings.TrimSpace(req.RPID))
	if rpID == "" {
		u, err := url.Parse(req.Origin)
		if err != nil || u.Hostname() == "" {
			return nativeFallback("invalid_request")
		}
		rpID = strings.ToLower(u.Hostname())
	}
	normRPID, normOrigin, err := passkey.ValidateRPIDOrigin(rpID, req.Origin)
	if err != nil {
		return nativeFallback("invalid_request")
	}
	if err := validateBase64URLNonEmpty(req.Challenge); err != nil {
		return nativeFallback("invalid_request")
	}
	if isCeremonyCancelled(ceremonyCtx, hostOpts) {
		return nativeRejected("NotAllowedError", "ceremony_cancelled")
	}

	// Explicitly bind to <home>/local.db so sources.json default remote/sync
	// settings and KEYREF_VAULT never affect the passkey host.
	opts := localvault.Options{
		Home:      home,
		VaultPath: filepath.Join(home, localvault.LocalDBFileName),
		LookupEnv: lookup,
	}

	switch req.Op {
	case "get":
		return handlePasskeyGet(ceremonyCtx, opts, req, normRPID, normOrigin, hostOpts)
	case "create":
		return handlePasskeyCreate(ceremonyCtx, opts, req, normRPID, normOrigin, hostOpts)
	default:
		return nativeFallback("invalid_request")
	}
}

func handlePasskeyGet(ctx context.Context, vaultOpts localvault.Options, req nativePasskeyRequest, normRPID, normOrigin string, hostOpts passkeyHostOptions) nativePasskeyResponse {
	if len(req.AllowCredentials) > maxAllowCredentials {
		return nativeFallback("invalid_request")
	}
	var allowed map[string]struct{}
	if len(req.AllowCredentials) > 0 {
		allowed = make(map[string]struct{}, len(req.AllowCredentials))
		for _, id := range req.AllowCredentials {
			rawID, err := base64.RawURLEncoding.Strict().DecodeString(id)
			if err != nil || len(rawID) == 0 || len(rawID) > 1023 || strings.ContainsAny(id, "=\r\n \t") {
				return nativeFallback("invalid_request")
			}
			allowed[id] = struct{}{}
		}
	}

	vault, err := localvault.OpenReadOnly(vaultOpts)
	if err != nil {
		if errors.Is(err, localvault.ErrVaultLocked) {
			return nativeFallback("locked")
		}
		return nativeFallback("vault_unavailable")
	}
	vaultClosed := false
	defer func() {
		if !vaultClosed {
			vault.Close()
		}
	}()

	entries, err := vault.List(ctx)
	if err != nil {
		return nativeFallback("vault_unavailable")
	}
	var candidates []local.Meta
	for _, m := range entries {
		if m.Type != "passkey" || m.Passkey == nil {
			continue
		}
		if !strings.EqualFold(m.Passkey.RPID, normRPID) {
			continue
		}
		if allowed != nil {
			if _, ok := allowed[m.Passkey.CredentialID]; !ok {
				continue
			}
		}
		candidates = append(candidates, m)
	}
	if len(candidates) == 0 {
		return nativeFallback("not_found")
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Passkey.CreatedAt != candidates[j].Passkey.CreatedAt {
			return candidates[i].Passkey.CreatedAt > candidates[j].Passkey.CreatedAt
		}
		return candidates[i].Ref < candidates[j].Ref
	})
	chosen := candidates[0]
	chosenRef := chosen.Ref
	chosenCredID := chosen.Passkey.CredentialID
	chosenRPID := chosen.Passkey.RPID
	confirmed := false
	if chosen.Passkey.Confirm == local.PasskeyConfirmAlways {
		// Drop the vault handle and its derived keys while the human decides,
		// then reopen after approval so `keyref lock` takes effect immediately.
		if err := vault.Close(); err != nil {
			return nativeFallback("vault_unavailable")
		}
		vaultClosed = true

		ok, err := askPasskeyConfirmation(ctx, hostOpts.confirmer, hostOpts.confirmTimeout, passkeyConfirmPrompt{
			RPID:     chosenRPID,
			RPName:   chosen.Passkey.RPName,
			Origin:   normOrigin,
			UserName: chosen.Passkey.UserName,
		})
		if err != nil {
			switch {
			case errors.Is(err, errPasskeyConfirmTimeout):
				return nativeRejected("NotAllowedError", "confirm_timeout")
			case errors.Is(err, errPasskeyConfirmDenied):
				return nativeRejected("NotAllowedError", "confirm_denied")
			case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
				return nativeRejected("NotAllowedError", "confirm_cancelled")
			default:
				return nativeRejected("NotAllowedError", "confirm_unavailable")
			}
		}
		if !ok {
			return nativeRejected("NotAllowedError", "confirm_denied")
		}
		confirmed = true
		if isCeremonyCancelled(ctx, hostOpts) {
			return nativeRejected("NotAllowedError", "confirm_cancelled")
		}
		if localvault.IsLocked(vaultOpts.Home) {
			return nativeFallback("locked")
		}
		vault, err = localvault.OpenReadOnly(vaultOpts)
		if err != nil {
			if errors.Is(err, localvault.ErrVaultLocked) {
				return nativeFallback("locked")
			}
			return nativeFallback("vault_unavailable")
		}
		vaultClosed = false
	}
	if isCeremonyCancelled(ctx, hostOpts) {
		if confirmed {
			return nativeRejected("NotAllowedError", "confirm_cancelled")
		}
		return nativeRejected("NotAllowedError", "ceremony_cancelled")
	}
	if localvault.IsLocked(vaultOpts.Home) {
		return nativeFallback("locked")
	}

	var assertRes *passkey.AssertResult
	err = vault.SignPasskey(ctx, chosenRef, func(meta local.PasskeyMeta, signer crypto.Signer) error {
		if isCeremonyCancelled(ctx, hostOpts) {
			return context.Canceled
		}
		if localvault.IsLocked(vaultOpts.Home) {
			return errPasskeyLockedDuring
		}
		if meta.CredentialID != chosenCredID || !strings.EqualFold(meta.RPID, chosenRPID) {
			return errPasskeyIdentityChanged
		}
		if allowed != nil {
			if _, ok := allowed[meta.CredentialID]; !ok {
				return errPasskeyIdentityChanged
			}
		}
		if meta.Confirm == local.PasskeyConfirmAlways && !confirmed {
			return errPasskeyConfirmNeeded
		}
		credID, err := base64.RawURLEncoding.Strict().DecodeString(meta.CredentialID)
		if err != nil {
			return err
		}
		var userHandle []byte
		if meta.UserHandle != "" {
			userHandle, err = base64.RawURLEncoding.Strict().DecodeString(meta.UserHandle)
			if err != nil {
				return err
			}
		}
		assertRes, err = passkey.SignAssertion(passkey.AssertRequest{
			CredentialID:  credID,
			RPID:          meta.RPID,
			RequestedRPID: normRPID,
			Origin:        normOrigin,
			Challenge:     req.Challenge,
			CrossOrigin:   false,
			Algorithm:     meta.Algorithm,
			UserHandle:    userHandle,
		}, signer)
		return err
	})
	if err != nil {
		switch {
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			if confirmed {
				return nativeRejected("NotAllowedError", "confirm_cancelled")
			}
			return nativeRejected("NotAllowedError", "ceremony_cancelled")
		case errors.Is(err, errPasskeyLockedDuring):
			return nativeFallback("locked")
		case errors.Is(err, errPasskeyIdentityChanged):
			return nativeRejected("NotAllowedError", "credential_changed")
		case errors.Is(err, local.ErrNotFound) && confirmed:
			return nativeRejected("NotAllowedError", "credential_changed")
		case errors.Is(err, errPasskeyConfirmNeeded):
			return nativeRejected("NotAllowedError", "confirm_required")
		default:
			return nativeFallback("vault_unavailable")
		}
	}

	b64u := base64.RawURLEncoding.EncodeToString
	credIDB64 := b64u(assertRes.CredentialID)
	var uhPtr *string
	if len(assertRes.UserHandle) > 0 {
		s := b64u(assertRes.UserHandle)
		uhPtr = &s
	}
	return nativePasskeyResponse{
		OK: true,
		Op: "get",
		Credential: &nativeCredential{
			ID:                      credIDB64,
			RawID:                   credIDB64,
			Type:                    "public-key",
			AuthenticatorAttachment: "platform",
			Response: nativeCredentialDetail{
				ClientDataJSON:    b64u(assertRes.ClientDataJSON),
				AuthenticatorData: b64u(assertRes.AuthenticatorData),
				Signature:         b64u(assertRes.Signature),
				UserHandle:        uhPtr,
			},
		},
	}
}

func handlePasskeyCreate(ctx context.Context, opts localvault.Options, req nativePasskeyRequest, normRPID, normOrigin string, hostOpts passkeyHostOptions) nativePasskeyResponse {
	alg, ok := selectPasskeyAlgorithm(req.Algs)
	if !ok {
		return nativeFallback("unsupported")
	}
	if !validPasskeyText(req.RPName) {
		return nativeFallback("invalid_request")
	}
	var userHandle []byte
	var userName string
	if req.User != nil {
		if !validPasskeyText(req.User.Name) || !validPasskeyText(req.User.DisplayName) {
			return nativeFallback("invalid_request")
		}
		if req.User.ID != "" {
			raw, err := base64.RawURLEncoding.Strict().DecodeString(req.User.ID)
			if err != nil || len(raw) == 0 || len(raw) > 64 || strings.ContainsAny(req.User.ID, "=\r\n \t") {
				return nativeFallback("invalid_request")
			}
			userHandle = raw
		}
		userName = req.User.Name
		if userName == "" {
			userName = req.User.DisplayName
		}
	}
	if len(req.ExcludeCredentials) > maxAllowCredentials {
		return nativeFallback("invalid_request")
	}
	excluded := make(map[string]struct{}, len(req.ExcludeCredentials))
	for _, id := range req.ExcludeCredentials {
		rawID, err := base64.RawURLEncoding.Strict().DecodeString(id)
		if err != nil || len(rawID) == 0 || len(rawID) > 1023 || strings.ContainsAny(id, "=\r\n \t") {
			return nativeFallback("invalid_request")
		}
		excluded[base64.RawURLEncoding.EncodeToString(rawID)] = struct{}{}
	}

	// Check ceremony cancellation before consuming the single-use arm token.
	if isCeremonyCancelled(ctx, hostOpts) {
		return nativeRejected("NotAllowedError", "ceremony_cancelled")
	}

	// Invariant 5: create() must never silently hijack native registration.
	// Require and atomically consume an explicit short-lived single-use arm token.
	armed, armConfirm, err := consumePasskeyArm(ctx, opts.Home, normRPID, time.Now())
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nativeRejected("NotAllowedError", "ceremony_cancelled")
		}
		return nativeFallback("not_armed")
	}
	if !armed {
		return nativeFallback("not_armed")
	}
	if isCeremonyCancelled(ctx, hostOpts) {
		return nativeRejected("NotAllowedError", "ceremony_cancelled")
	}

	vault, err := localvault.Open(opts)
	if err != nil {
		if errors.Is(err, localvault.ErrVaultLocked) {
			return nativeFallback("locked")
		}
		return nativeFallback("vault_unavailable")
	}
	defer vault.Close()

	if len(excluded) > 0 {
		entries, err := vault.List(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nativeRejected("NotAllowedError", "ceremony_cancelled")
			}
			return nativeFallback("vault_unavailable")
		}
		for _, m := range entries {
			if m.Type != "passkey" || m.Passkey == nil {
				continue
			}
			if !strings.EqualFold(m.Passkey.RPID, normRPID) {
				continue
			}
			if _, ok := excluded[m.Passkey.CredentialID]; ok {
				return nativeRejected("InvalidStateError", "excluded_credential")
			}
		}
	}

	res, err := passkey.CreateCredential(passkey.CreateRequest{
		RPID:        normRPID,
		Origin:      normOrigin,
		Challenge:   req.Challenge,
		CrossOrigin: false,
		Algorithm:   alg,
	})
	if err != nil {
		return nativeFallback("invalid_request")
	}
	defer keycrypto.WipeKey(res.PrivateKey)

	spki, err := passkey.COSEKeyToSPKI(res.Algorithm, res.PublicKeyCOSE)
	if err != nil {
		return nativeFallback("vault_unavailable")
	}

	ref, err := generatePasskeyRef(normRPID)
	if err != nil {
		return nativeFallback("vault_unavailable")
	}
	desc := "Passkey for " + normRPID
	if userName != "" {
		desc = "Passkey for " + normRPID + " (" + userName + ")"
	}
	if hostOpts.beforeCreateCommit != nil {
		hostOpts.beforeCreateCommit()
	}
	if isCeremonyCancelled(ctx, hostOpts) {
		return nativeRejected("NotAllowedError", "ceremony_cancelled")
	}
	if _, err := vault.PutPasskey(ctx, ref, local.PutPasskeyOptions{
		Description:  desc,
		CredentialID: res.CredentialID,
		RPID:         res.RPID,
		RPName:       req.RPName,
		UserHandle:   userHandle,
		UserName:     userName,
		Algorithm:    res.Algorithm,
		PublicKey:    res.PublicKeyCOSE,
		PrivateKey:   res.PrivateKey,
		Confirm:      armConfirm,
	}); err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nativeRejected("NotAllowedError", "ceremony_cancelled")
		}
		return nativeFallback("vault_unavailable")
	}

	b64u := base64.RawURLEncoding.EncodeToString
	credIDB64 := b64u(res.CredentialID)
	return nativePasskeyResponse{
		OK:  true,
		Op:  "create",
		Ref: ref,
		Credential: &nativeCredential{
			ID:                      credIDB64,
			RawID:                   credIDB64,
			Type:                    "public-key",
			AuthenticatorAttachment: "platform",
			Response: nativeCredentialDetail{
				ClientDataJSON:     b64u(res.ClientDataJSON),
				AuthenticatorData:  b64u(res.AuthenticatorData),
				AttestationObject:  b64u(res.AttestationObject),
				PublicKey:          b64u(spki),
				PublicKeyAlgorithm: res.Algorithm,
				Transports:         []string{"internal"},
			},
		},
	}
}

func selectPasskeyAlgorithm(algs []int) (int, bool) {
	if len(algs) == 0 {
		return passkey.AlgES256, true
	}
	for _, a := range algs {
		if passkey.SupportedAlgorithm(a) {
			return a, true
		}
	}
	return 0, false
}

func validateBase64URLNonEmpty(s string) error {
	if s == "" || strings.ContainsAny(s, "=\r\n \t") {
		return errors.New("invalid base64url")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) == 0 {
		return errors.New("invalid base64url")
	}
	return nil
}

func validPasskeyText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\r\n")
}

func generatePasskeyRef(rpID string) (string, error) {
	var b strings.Builder
	b.WriteString("pk-")
	lastDash := false
	for i := range len(rpID) {
		c := rpID[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			lastDash = false
		} else if !lastDash && b.Len() > 3 {
			b.WriteByte('-')
			lastDash = true
		}
		if b.Len() >= 48 {
			break
		}
	}
	s := strings.TrimRight(b.String(), "-")
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	ref := s + "-" + hex.EncodeToString(rnd[:])
	if !local.ValidRef(ref) {
		ref = "pk-" + hex.EncodeToString(rnd[:])
	}
	return ref, nil
}

func passkeyArmPath(home string) string {
	return filepath.Join(home, passkeyArmFileName)
}

func consumePasskeyArm(ctx context.Context, home, rpID string, now time.Time) (bool, string, error) {
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	path := passkeyArmPath(home)
	// Avoid creating the advisory lock file when not armed.
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return false, "", nil
	} else if err != nil {
		return false, "", err
	}

	var consumed bool
	var confirm string
	err := atomicfile.WithLock(path, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var rec passkeyArmRecord
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rec); err != nil {
			_ = os.Remove(path)
			return nil
		}
		var extra any
		if err := dec.Decode(&extra); err != io.EOF {
			_ = os.Remove(path)
			return nil
		}
		if rec.V != 1 || rec.Token == "" || rec.ExpiresAt <= 0 ||
			(rec.Confirm != "" && rec.Confirm != local.PasskeyConfirmNever && rec.Confirm != local.PasskeyConfirmAlways) {
			_ = os.Remove(path)
			return nil
		}
		if now.UnixMilli() > rec.ExpiresAt {
			_ = os.Remove(path)
			return nil
		}
		if rec.RPID != "" && !strings.EqualFold(rec.RPID, rpID) {
			// Leave the arm token intact for the intended RP ID.
			return nil
		}
		confirm = rec.Confirm
		if confirm == "" {
			// Fail safe: an arm record without an explicit policy always confirms.
			confirm = local.PasskeyConfirmAlways
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// Single-use: remove before generating/saving the credential so
		// concurrent or replayed create() calls cannot reuse it.
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		consumed = true
		return nil
	})
	if err != nil {
		return false, "", err
	}
	return consumed, confirm, nil
}

// ---- keyref passkey arm ----

func confirmPasskeyArmNever(rpID string, ttl time.Duration) error {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("arming a passkey with --confirm never requires a controlling terminal to confirm: %v", err)
	}
	defer tty.Close()
	return confirmPasskeyArmNeverWithIO(tty, tty, rpID, ttl)
}

func confirmPasskeyArmNeverWithIO(w io.Writer, r io.Reader, rpID string, ttl time.Duration) error {
	scope := "any RP"
	if rpID != "" {
		scope = fmt.Sprintf("rpId=%s", rpID)
	}
	if _, err := fmt.Fprintf(w, "arm one-time passkey creation for %s (ttl=%s) with confirm=never (assertions will not require OS confirmation)? [y/N] ", scope, ttl); err != nil {
		return fmt.Errorf("could not write the confirmation prompt: %v", err)
	}
	answer, err := readConfirmLine(r)
	if err != nil {
		return fmt.Errorf("could not read the confirmation: %v", err)
	}
	if !confirmed(answer) {
		return errors.New("passkey arm with confirm=never cancelled: no confirmation on the controlling terminal")
	}
	return nil
}

func cmdPasskeyArm(args []string) int {
	return cmdPasskeyArmWithConfirm(args, confirmPasskeyArmNever)
}

func cmdPasskeyArmWithConfirm(args []string, confirmNeverFn func(rpID string, ttl time.Duration) error) int {
	fs := flag.NewFlagSet("passkey arm", flag.ContinueOnError)
	rpID := fs.String("rp-id", "", "optional RP ID restriction")
	ttl := fs.Duration("ttl", defaultPasskeyArmTTL, "authorization lifetime (max 5m)")
	confirm := fs.String("confirm", local.PasskeyConfirmAlways, "confirmation policy for the created passkey (always or never)")
	disarm := fs.Bool("disarm", false, "revoke any pending passkey creation authorization")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	doc := commandHelp{
		args:    "[--rp-id RPID] [--ttl DURATION] [--confirm always|never] [--disarm] [--json]",
		summary: "Authorize one short-lived passkey creation in the local vault via the browser host. Defaults to --confirm always; --confirm never requires controlling-terminal confirmation.",
		groups: []flagGroup{
			{"Authorization", []string{"rp-id RPID", "ttl DURATION", "confirm always|never", "disarm"}},
			{"Output", []string{"json"}},
		},
		examples: []string{
			"keyref passkey arm",
			"keyref passkey arm --rp-id example.com --ttl 60s",
			"keyref passkey arm --rp-id example.com --confirm never",
			"keyref passkey arm --disarm",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("passkey arm", err)
	}
	if len(rest) != 0 {
		return usageError("passkey arm", "unexpected argument %q", rest[0])
	}
	if *disarm {
		p, err := config.Locate()
		if err != nil {
			return fatalf(1, "%v", err)
		}
		path := passkeyArmPath(p.Dir)
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fatalf(1, "could not disarm passkey creation: %v", err)
		}
		return printReceipt(*jsonOut, writeReceipt{Action: "disarm", Vault: localvault.LocalName}, "Passkey creation disarmed")
	}

	if *ttl <= 0 || *ttl > maxPasskeyArmTTL {
		return usageError("passkey arm", "--ttl must be between 1ms and %s", maxPasskeyArmTTL)
	}
	armConfirm := *confirm
	if armConfirm != local.PasskeyConfirmAlways && armConfirm != local.PasskeyConfirmNever {
		return usageError("passkey arm", "--confirm must be always or never")
	}
	normRP := strings.ToLower(strings.TrimSpace(*rpID))
	if normRP != "" && !passkey.ValidRPID(normRP) {
		return usageError("passkey arm", "invalid --rp-id %q", *rpID)
	}

	p, err := config.Resolve()
	if err != nil {
		return fatalf(1, "%v", err)
	}
	if localvault.IsLocked(p.Dir) {
		return fatalf(exitcode.SessionLocked, "%v", errLocalLocked)
	}
	if armConfirm == local.PasskeyConfirmNever {
		if err := confirmNeverFn(normRP, *ttl); err != nil {
			return fatalf(exitcode.PolicyRejection, "%v", err)
		}
	}

	var tokenBytes [16]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return fatalf(1, "could not generate arm token: %v", err)
	}
	now := time.Now()
	expiresAt := now.Add(*ttl)
	rec := passkeyArmRecord{
		V:         1,
		Token:     hex.EncodeToString(tokenBytes[:]),
		RPID:      normRP,
		Confirm:   armConfirm,
		CreatedAt: now.UnixMilli(),
		ExpiresAt: expiresAt.UnixMilli(),
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return fatalf(1, "%v", err)
	}
	path := passkeyArmPath(p.Dir)
	if err := atomicfile.Write(path, raw); err != nil {
		return fatalf(1, "could not write arm authorization: %v", err)
	}
	effectiveConfirm := armConfirm
	if *jsonOut {
		out := struct {
			Action    string `json:"action"`
			Vault     string `json:"vault"`
			RPID      string `json:"rp_id,omitempty"`
			Confirm   string `json:"confirm"`
			ExpiresAt int64  `json:"expires_at"`
			SingleUse bool   `json:"single_use"`
		}{
			Action:    "arm",
			Vault:     localvault.LocalName,
			RPID:      normRP,
			Confirm:   effectiveConfirm,
			ExpiresAt: rec.ExpiresAt,
			SingleUse: true,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(out); err != nil {
			return fatalf(1, "%v", err)
		}
		return 0
	}
	if normRP != "" {
		fmt.Printf("Armed one-time passkey creation for %s (confirm=%s) until %s\n", normRP, effectiveConfirm, expiresAt.UTC().Format(time.RFC3339))
	} else {
		fmt.Printf("Armed one-time passkey creation (confirm=%s) until %s\n", effectiveConfirm, expiresAt.UTC().Format(time.RFC3339))
	}
	return 0
}

// ---- keyref passkey install-host ----

type nativeMessagingManifest struct {
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Path           string   `json:"path"`
	Type           string   `json:"type"`
	AllowedOrigins []string `json:"allowed_origins"`
}

func defaultNativeMessagingDirs(browser string) ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	var chromeDir, chromiumDir string
	switch runtime.GOOS {
	case "darwin":
		chromeDir = filepath.Join(home, "Library", "Application Support", "Google", "Chrome", "NativeMessagingHosts")
		chromiumDir = filepath.Join(home, "Library", "Application Support", "Chromium", "NativeMessagingHosts")
	default:
		cfgBase := os.Getenv("XDG_CONFIG_HOME")
		if cfgBase == "" {
			cfgBase = filepath.Join(home, ".config")
		}
		chromeDir = filepath.Join(cfgBase, "google-chrome", "NativeMessagingHosts")
		chromiumDir = filepath.Join(cfgBase, "chromium", "NativeMessagingHosts")
	}
	switch browser {
	case "chrome":
		return []string{chromeDir}, nil
	case "chromium":
		return []string{chromiumDir}, nil
	case "both":
		return []string{chromeDir, chromiumDir}, nil
	default:
		return nil, fmt.Errorf("unsupported --browser %q (expected chrome, chromium, or both)", browser)
	}
}

func ensureHostSymlink(binDir, targetExe string) (string, error) {
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", err
	}
	linkPath := filepath.Join(binDir, passkeyHostBinaryName)
	if info, err := os.Lstat(linkPath); err == nil {
		if info.Mode()&os.ModeSymlink == 0 {
			return "", fmt.Errorf("%s already exists and is not a symlink", linkPath)
		}
		if cur, rerr := os.Readlink(linkPath); rerr == nil && cur == targetExe {
			return linkPath, nil
		}
		if err := os.Remove(linkPath); err != nil {
			return "", err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := os.Symlink(targetExe, linkPath); err != nil {
		return "", err
	}
	return linkPath, nil
}

func cmdPasskeyInstallHost(args []string) int {
	fs := flag.NewFlagSet("passkey install-host", flag.ContinueOnError)
	browser := fs.String("browser", "chrome", "target browser (chrome, chromium, or both)")
	dir := fs.String("dir", "", "custom NativeMessagingHosts directory (overrides --browser)")
	binDir := fs.String("bin-dir", "", "directory for the keyref-passkey-host symlink (defaults to keyref executable directory)")
	extID := fs.String("extension-id", passkeyExtensionID, "Chrome extension ID allowed to connect")
	jsonOut := fs.Bool("json", false, "output compact JSON")
	doc := commandHelp{
		args:    "[--browser chrome|chromium|both] [--dir PATH] [--bin-dir PATH] [--extension-id ID] [--json]",
		summary: "Install the keyref-passkey-host symlink and Native Messaging manifest.",
		groups: []flagGroup{
			{"Target", []string{"browser chrome|chromium|both", "dir PATH", "bin-dir PATH", "extension-id ID"}},
			{"Output", []string{"json"}},
		},
		examples: []string{
			"keyref passkey install-host",
			"keyref passkey install-host --browser chromium",
			"keyref passkey install-host --dir /tmp/nmh --bin-dir /tmp/bin",
		},
	}
	if handleHelp(fs, doc, args) {
		return 0
	}
	rest, err := parseArgs(fs, args)
	if err != nil {
		return parseError("passkey install-host", err)
	}
	if len(rest) != 0 {
		return usageError("passkey install-host", "unexpected argument %q", rest[0])
	}
	if !isValidExtensionID(*extID) {
		return usageError("passkey install-host", "invalid --extension-id (expected 32 lowercase characters a-p)")
	}

	var manifestDirs []string
	if strings.TrimSpace(*dir) != "" {
		absDir, err := filepath.Abs(*dir)
		if err != nil {
			return usageError("passkey install-host", "invalid --dir: %v", err)
		}
		manifestDirs = []string{absDir}
	} else {
		manifestDirs, err = defaultNativeMessagingDirs(strings.ToLower(strings.TrimSpace(*browser)))
		if err != nil {
			return usageError("passkey install-host", "%v", err)
		}
	}

	exe, err := os.Executable()
	if err != nil {
		return fatalf(1, "could not locate keyref binary: %v", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	exe, err = filepath.Abs(exe)
	if err != nil {
		return fatalf(1, "could not resolve keyref binary path: %v", err)
	}

	linkDir := strings.TrimSpace(*binDir)
	if linkDir == "" {
		linkDir = filepath.Dir(exe)
	} else {
		linkDir, err = filepath.Abs(linkDir)
		if err != nil {
			return usageError("passkey install-host", "invalid --bin-dir: %v", err)
		}
	}
	linkPath, err := ensureHostSymlink(linkDir, exe)
	if err != nil {
		return fatalf(1, "could not install %s symlink: %v", passkeyHostBinaryName, err)
	}

	manifest := nativeMessagingManifest{
		Name:           passkeyHostName,
		Description:    "Keyref local passkey native messaging host",
		Path:           linkPath,
		Type:           "stdio",
		AllowedOrigins: []string{"chrome-extension://" + *extID + "/"},
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fatalf(1, "%v", err)
	}
	raw = append(raw, '\n')

	var written []string
	for _, d := range manifestDirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fatalf(1, "could not create %s: %v", d, err)
		}
		mPath := filepath.Join(d, passkeyHostName+".json")
		if err := atomicfile.Write(mPath, raw); err != nil {
			return fatalf(1, "could not write %s: %v", mPath, err)
		}
		written = append(written, mPath)
	}

	if *jsonOut {
		out := struct {
			Action      string   `json:"action"`
			Name        string   `json:"name"`
			HostPath    string   `json:"host_path"`
			ExtensionID string   `json:"extension_id"`
			Manifests   []string `json:"manifests"`
		}{
			Action:      "install-host",
			Name:        passkeyHostName,
			HostPath:    linkPath,
			ExtensionID: *extID,
			Manifests:   written,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(out); err != nil {
			return fatalf(1, "%v", err)
		}
		return 0
	}
	fmt.Printf("Installed %s -> %s\n", linkPath, exe)
	for _, m := range written {
		fmt.Printf("Wrote manifest %s\n", m)
	}
	return 0
}
