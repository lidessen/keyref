package local

import (
	"bytes"
	"context"
	"crypto"
	"database/sql"
	"encoding/base64"
	"errors"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/lidessen/keyref/lib/passkey"
	keycrypto "github.com/lidessen/keyref/proto/crypto"
)

// Confirmation policy values stored inside encrypted passkey Meta.
const (
	PasskeyConfirmNever  = "never"
	PasskeyConfirmAlways = "always"
)

var (
	// ErrPasskeyRefused reports an attempt to export, reveal, inject, push,
	// or unsafely overwrite a local passkey entry.
	ErrPasskeyRefused = errors.New("passkey private key material cannot be exported, injected, or overwritten")
	// ErrNotPasskey reports a passkey operation on a non-passkey entry.
	ErrNotPasskey = errors.New("local item is not a passkey")
	// ErrPasskeyChanged reports a passkey whose credential ID no longer matches
	// the identity confirmed by the caller.
	ErrPasskeyChanged = errors.New("passkey credential identity changed")
)

// PasskeyMeta stores non-secret WebAuthn metadata inside the encrypted Meta
// envelope of a local passkey entry. Confirmation policy lives here rather
// than in an external file so metadata and policy stay bound together.
type PasskeyMeta struct {
	CredentialID string `json:"credentialId"`
	RPID         string `json:"rpId"`
	RPName       string `json:"rpName,omitempty"`
	UserHandle   string `json:"userHandle,omitempty"`
	UserName     string `json:"userName,omitempty"`
	Algorithm    int    `json:"alg"`
	PublicKey    string `json:"publicKey"`
	SignCount    uint32 `json:"signCount"`
	Confirm      string `json:"confirm"`
	CreatedAt    int64  `json:"createdAt,omitempty"`
}

// PutPasskeyOptions holds the inputs for storing an explicit local passkey.
// The caller retains ownership of PrivateKey and must wipe it after PutPasskey returns.
type PutPasskeyOptions struct {
	Description  string
	CredentialID []byte
	RPID         string
	RPName       string
	UserHandle   []byte
	UserName     string
	Algorithm    int
	PublicKey    []byte // canonical COSE_Key bytes
	PrivateKey   []byte // raw 32-byte P-256 scalar or Ed25519 seed
	Confirm      string // "never" (default) | "always"
}

const (
	passkeyPayloadPrefix = `{"v":1,"type":"passkey","credId":"`
	passkeyRPIDField     = `","rpId":"`
	passkeyAlgField      = `","alg":`
	passkeyCountField    = `,"signCount":`
	passkeyPubField      = `,"pub":"`
	passkeyPrivField     = `","priv":"`
	passkeyPayloadEnd    = `"}`
)

func looksLikePasskeyPayload(plain []byte) bool {
	return bytes.HasPrefix(plain, []byte(passkeyPayloadPrefix)) &&
		bytes.Contains(plain, []byte(passkeyRPIDField)) &&
		bytes.Contains(plain, []byte(passkeyAlgField)) &&
		bytes.Contains(plain, []byte(passkeyCountField)) &&
		bytes.Contains(plain, []byte(passkeyPubField)) &&
		bytes.Contains(plain, []byte(passkeyPrivField)) &&
		bytes.HasSuffix(plain, []byte(passkeyPayloadEnd))
}

func validPasskeyMeta(m *Meta) bool {
	if m.Type != "passkey" {
		return m.Passkey == nil
	}
	pk := m.Passkey
	if pk == nil {
		return false
	}
	if m.Username != "" || m.URL != "" || m.Host != "" || m.Port != 0 || m.SSHAuth != "" || m.Fingerprint != "" {
		return false
	}
	if len(m.Policy.AllowedHosts) != 0 || len(m.Policy.ExpectedCommands) != 0 || m.Policy.AllowArgv {
		return false
	}
	if m.Masked != "***" || m.Bytes != passkey.RawPrivateKeySize {
		return false
	}
	if pk.SignCount != 0 {
		return false
	}
	if pk.Confirm != PasskeyConfirmNever && pk.Confirm != PasskeyConfirmAlways {
		return false
	}
	if !passkey.ValidRPID(pk.RPID) || !passkey.SupportedAlgorithm(pk.Algorithm) {
		return false
	}
	if !utf8.ValidString(pk.RPName) || strings.ContainsAny(pk.RPName, "\x00\r\n") ||
		!utf8.ValidString(pk.UserName) || strings.ContainsAny(pk.UserName, "\x00\r\n") {
		return false
	}
	credID, err := decodeStrictBase64URL(pk.CredentialID)
	if err != nil || len(credID) == 0 || len(credID) > 1023 {
		return false
	}
	if pk.UserHandle != "" {
		uh, err := decodeStrictBase64URL(pk.UserHandle)
		if err != nil || len(uh) == 0 || len(uh) > 64 {
			return false
		}
	}
	pub, err := decodeStrictBase64URL(pk.PublicKey)
	if err != nil || passkey.VerifyCOSEKey(pk.Algorithm, pub) != nil {
		return false
	}
	return true
}

func decodeStrictBase64URL(s string) ([]byte, error) {
	if s == "" || strings.ContainsAny(s, "=\r\n \t") {
		return nil, ErrCorruptStore
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func encodePasskey(pk *PasskeyMeta, priv []byte) ([]byte, error) {
	algStr := strconv.Itoa(pk.Algorithm)
	b64 := base64.StdEncoding
	size := len(passkeyPayloadPrefix) + len(pk.CredentialID) +
		len(passkeyRPIDField) + len(pk.RPID) +
		len(passkeyAlgField) + len(algStr) +
		len(passkeyCountField) + 1 + // "0"
		len(passkeyPubField) + len(pk.PublicKey) +
		len(passkeyPrivField) + b64.EncodedLen(len(priv)) +
		len(passkeyPayloadEnd)
	if size > maxValue {
		return nil, ErrInvalidValueSize
	}
	data := make([]byte, 0, size)
	data = append(data, passkeyPayloadPrefix...)
	data = append(data, pk.CredentialID...)
	data = append(data, passkeyRPIDField...)
	data = append(data, pk.RPID...)
	data = append(data, passkeyAlgField...)
	data = append(data, algStr...)
	data = append(data, passkeyCountField...)
	data = append(data, '0')
	data = append(data, passkeyPubField...)
	data = append(data, pk.PublicKey...)
	data = append(data, passkeyPrivField...)
	data = b64.AppendEncode(data, priv)
	data = append(data, passkeyPayloadEnd...)
	return data, nil
}

// decodeAndValidatePasskey reads the canonical passkey envelope directly from
// the decrypted buffer (avoiding JSON decoder heap copies), cross-validates
// every field against m.Passkey, and verifies that the decrypted private key
// derives the exact COSE_Key stored in both Meta and blob.
// On success the caller owns the returned private key slice and must wipe it.
func decodeAndValidatePasskey(plain []byte, m *Meta) ([]byte, error) {
	if m == nil || m.Type != "passkey" || !validPasskeyMeta(m) {
		return nil, ErrCorruptStore
	}
	pk := m.Passkey
	data, ok := bytes.CutPrefix(plain, []byte(passkeyPayloadPrefix))
	if !ok {
		return nil, ErrCorruptStore
	}
	credID, data, ok := bytes.Cut(data, []byte(passkeyRPIDField))
	if !ok {
		return nil, ErrCorruptStore
	}
	rpID, data, ok := bytes.Cut(data, []byte(passkeyAlgField))
	if !ok {
		return nil, ErrCorruptStore
	}
	algBytes, data, ok := bytes.Cut(data, []byte(passkeyCountField))
	if !ok {
		return nil, ErrCorruptStore
	}
	countBytes, data, ok := bytes.Cut(data, []byte(passkeyPubField))
	if !ok {
		return nil, ErrCorruptStore
	}
	pubBytesB64, privBytesB64, ok := bytes.Cut(data, []byte(passkeyPrivField))
	if !ok {
		return nil, ErrCorruptStore
	}
	privBytesB64, ok = bytes.CutSuffix(privBytesB64, []byte(passkeyPayloadEnd))
	if !ok {
		return nil, ErrCorruptStore
	}
	if !bytes.Equal(credID, []byte(pk.CredentialID)) ||
		!bytes.Equal(rpID, []byte(pk.RPID)) ||
		!bytes.Equal(algBytes, []byte(strconv.Itoa(pk.Algorithm))) ||
		!bytes.Equal(countBytes, []byte("0")) ||
		!bytes.Equal(pubBytesB64, []byte(pk.PublicKey)) {
		return nil, ErrCorruptStore
	}
	if bytes.ContainsAny(privBytesB64, "\r\n") {
		return nil, ErrCorruptStore
	}
	b64 := base64.StdEncoding.Strict()
	priv := make([]byte, b64.DecodedLen(len(privBytesB64)))
	n, err := b64.Decode(priv, privBytesB64)
	if err != nil {
		keycrypto.WipeKey(priv)
		return nil, ErrCorruptStore
	}
	priv = priv[:n]
	if len(priv) != passkey.RawPrivateKeySize || len(priv) != m.Bytes {
		keycrypto.WipeKey(priv)
		return nil, ErrCorruptStore
	}
	pubCOSE, err := decodeStrictBase64URL(pk.PublicKey)
	if err != nil {
		keycrypto.WipeKey(priv)
		return nil, ErrCorruptStore
	}
	if err := passkey.VerifyPrivateMatchesCOSE(pk.Algorithm, priv, pubCOSE); err != nil {
		keycrypto.WipeKey(priv)
		return nil, ErrCorruptStore
	}
	return priv, nil
}

// PutPasskey stores an explicit WebAuthn passkey credential with signCount=0
// and confirmation policy stored inside encrypted Meta (default "never").
func (s *Store) PutPasskey(ctx context.Context, ref string, opts PutPasskeyOptions) (created bool, err error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return false, ErrClosed
	}
	if s.readOnly {
		return false, ErrReadOnly
	}
	if !ValidRef(ref) {
		return false, ErrInvalidRef
	}
	confirm := opts.Confirm
	if confirm == "" {
		confirm = PasskeyConfirmNever
	}
	if confirm != PasskeyConfirmNever && confirm != PasskeyConfirmAlways {
		return false, ErrInvalidStore
	}
	rpID := strings.ToLower(opts.RPID)
	if !passkey.ValidRPID(rpID) || !passkey.SupportedAlgorithm(opts.Algorithm) {
		return false, ErrInvalidStore
	}
	if len(opts.CredentialID) == 0 || len(opts.CredentialID) > 1023 || len(opts.UserHandle) > 64 {
		return false, ErrInvalidStore
	}
	if len(opts.PrivateKey) != passkey.RawPrivateKeySize {
		return false, ErrInvalidValueSize
	}
	if err := passkey.VerifyCOSEKey(opts.Algorithm, opts.PublicKey); err != nil {
		return false, ErrInvalidStore
	}
	if err := passkey.VerifyPrivateMatchesCOSE(opts.Algorithm, opts.PrivateKey, opts.PublicKey); err != nil {
		return false, ErrInvalidStore
	}
	now := time.Now().UnixMilli()
	pk := &PasskeyMeta{
		CredentialID: base64.RawURLEncoding.EncodeToString(opts.CredentialID),
		RPID:         rpID,
		RPName:       opts.RPName,
		UserName:     opts.UserName,
		Algorithm:    opts.Algorithm,
		PublicKey:    base64.RawURLEncoding.EncodeToString(opts.PublicKey),
		SignCount:    passkey.SignCount,
		Confirm:      confirm,
		CreatedAt:    now,
	}
	if len(opts.UserHandle) > 0 {
		pk.UserHandle = base64.RawURLEncoding.EncodeToString(opts.UserHandle)
	}
	m := &Meta{
		V:           1,
		Ref:         ref,
		Description: opts.Description,
		Masked:      "***",
		Bytes:       len(opts.PrivateKey),
		UpdatedAt:   now,
		Policy:      Policy{AllowedHosts: []string{}},
		Type:        "passkey",
		Passkey:     pk,
	}
	if !validPasskeyMeta(m) {
		return false, ErrInvalidStore
	}
	stored, err := encodePasskey(pk, opts.PrivateKey)
	if err != nil {
		return false, err
	}
	defer keycrypto.WipeKey(stored)
	id, err := s.entryID(ref)
	if err != nil {
		return false, err
	}
	metaBlob, err := s.sealMeta(id, m)
	if err != nil {
		return false, err
	}
	if len(metaBlob) > maxMeta {
		return false, ErrMetaTooLarge
	}
	aad, err := keycrypto.SecretAAD(s.id, id)
	if err != nil {
		return false, classify(ErrInvalidStore, "", err)
	}
	blob, err := keycrypto.SealBlob(s.key, aad, stored)
	if err != nil {
		return false, classify(ErrInvalidStore, "", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not start a transaction", err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE metadata SET writes=writes+1 WHERE writes < ?", writeCap)
	if err != nil {
		return false, writeBudgetError(ctx, tx, "writes < ?", []any{writeCap}, err)
	}
	count, err := res.RowsAffected()
	if err != nil {
		return false, sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not count the write", err)
	}
	if count != 1 {
		return false, writeBudgetError(ctx, tx, "writes < ?", []any{writeCap}, nil)
	}
	var exists int
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM entries WHERE id = ?)", id).Scan(&exists); err != nil {
		return false, sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not read the entry", err)
	}
	if exists != 0 {
		var oldMeta []byte
		var metaNull bool
		if err := tx.QueryRowContext(ctx, "SELECT substr(meta,1,?), meta IS NULL FROM entries WHERE id = ?", maxMeta+1, id).Scan(&oldMeta, &metaNull); err != nil {
			return false, sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not inspect the existing entry", err)
		}
		if metaNull {
			return false, ErrPasskeyRefused
		}
		existing, err := s.openMeta(id, oldMeta)
		if err != nil || existing.Type != "passkey" {
			return false, ErrPasskeyRefused
		}
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO entries(id,meta,blob) VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET meta=excluded.meta, blob=excluded.blob", id, metaBlob, blob)
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return false, sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not commit the write", err)
	}
	return exists == 0, nil
}

// UpdatePasskeyConfirm changes an existing passkey's confirmation policy in
// its encrypted Meta. It binds the update to expectedCredentialID inside the
// transaction, cross-validates Meta against the secret blob without rewriting
// the blob, and fails closed on missing, non-passkey, replaced, or corrupt entries.
func (s *Store) UpdatePasskeyConfirm(ctx context.Context, ref, expectedCredentialID, confirm string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return ErrClosed
	}
	if s.readOnly {
		return ErrReadOnly
	}
	if confirm != PasskeyConfirmNever && confirm != PasskeyConfirmAlways {
		return ErrInvalidStore
	}
	if expectedCredentialID == "" {
		return ErrInvalidStore
	}
	if !ValidRef(ref) {
		return ErrInvalidRef
	}
	if !s.hasMetaCol {
		return ErrNotFound
	}
	id, err := s.entryID(ref)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not start a policy update", err)
	}
	defer tx.Rollback()
	var blob, metaBlob []byte
	var blobLen int64
	var metaNull bool
	err = tx.QueryRowContext(ctx,
		"SELECT substr(blob,1,?),length(blob),substr(meta,1,?),meta IS NULL FROM entries WHERE id = ?",
		maxValue+29, maxMeta+1, id).Scan(&blob, &blobLen, &metaBlob, &metaNull)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not read the entry", err)
	}
	if metaNull {
		return ErrNotPasskey
	}
	m, err := s.openMeta(id, metaBlob)
	if err != nil {
		return err
	}
	if m.Ref != ref {
		return ErrCorruptStore
	}
	if m.Type != "passkey" || m.Passkey == nil {
		return ErrNotPasskey
	}
	if m.Passkey.CredentialID != expectedCredentialID {
		return ErrPasskeyChanged
	}
	if blobLen < 28 || blobLen > maxValue+28 {
		return ErrCorruptStore
	}
	aad, err := keycrypto.SecretAAD(s.id, id)
	if err != nil {
		return classify(ErrInvalidStore, "", err)
	}
	plain, err := keycrypto.OpenBlob(s.key, aad, blob)
	if err != nil {
		return classify(ErrCorruptStore, "", err)
	}
	defer keycrypto.WipeKey(plain)
	priv, err := decodeAndValidatePasskey(plain, m)
	if err != nil {
		return err
	}
	defer keycrypto.WipeKey(priv)
	if m.Passkey.Confirm == confirm {
		return nil
	}
	m.Passkey.Confirm = confirm
	m.UpdatedAt = time.Now().UnixMilli()
	if !validPasskeyMeta(m) {
		return ErrCorruptStore
	}
	sealed, err := s.sealMeta(id, m)
	if err != nil {
		return err
	}
	if len(sealed) > maxMeta {
		return ErrMetaTooLarge
	}
	res, err := tx.ExecContext(ctx, "UPDATE metadata SET writes=writes+1 WHERE writes < ?", writeCap)
	if err != nil {
		return writeBudgetError(ctx, tx, "writes < ?", []any{writeCap}, err)
	}
	count, err := res.RowsAffected()
	if err != nil {
		return sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not count the write", err)
	}
	if count != 1 {
		return writeBudgetError(ctx, tx, "writes < ?", []any{writeCap}, nil)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE entries SET meta=? WHERE id=?", sealed, id); err != nil {
		return sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not update the policy", err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not commit the write", err)
	}
	return nil
}

// scopedSigner prevents a crypto.Signer from being retained or invoked after
// SignPasskey exits and wipes the underlying key material.
type scopedSigner struct {
	active atomic.Bool
	inner  crypto.Signer
}

func (s *scopedSigner) Public() crypto.PublicKey {
	if !s.active.Load() {
		return nil
	}
	return s.inner.Public()
}

func (s *scopedSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if !s.active.Load() {
		return nil, passkey.ErrSigningFailed
	}
	return s.inner.Sign(rand, digest, opts)
}

// SignPasskey decrypts a passkey's private key strictly inside this call's
// stack frame, cross-validates Meta and blob, passes a scoped crypto.Signer
// (never raw private key bytes) to fn, and wipes all key material on return.
// It never writes to the database, so OpenReadOnly stays strictly zero-write.
func (s *Store) SignPasskey(ctx context.Context, ref string, fn func(meta PasskeyMeta, signer crypto.Signer) error) error {
	if fn == nil {
		return ErrInvalidStore
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return ErrClosed
	}
	if !s.hasMetaCol {
		return ErrNotFound
	}
	id, err := s.entryID(ref)
	if err != nil {
		return err
	}
	var blob, metaBlob []byte
	var blobLen int64
	var metaNull bool
	err = s.db.QueryRowContext(ctx,
		"SELECT substr(blob,1,?),length(blob),substr(meta,1,?),meta IS NULL FROM entries WHERE id = ?",
		maxValue+29, maxMeta+1, id).Scan(&blob, &blobLen, &metaBlob, &metaNull)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not read the entry", err)
	}
	if metaNull {
		return ErrCorruptStore
	}
	if blobLen < 28 || blobLen > maxValue+28 {
		return ErrCorruptStore
	}
	m, err := s.openMeta(id, metaBlob)
	if err != nil || m.Ref != ref {
		return ErrCorruptStore
	}
	if m.Type != "passkey" {
		return ErrNotPasskey
	}
	aad, err := keycrypto.SecretAAD(s.id, id)
	if err != nil {
		return classify(ErrInvalidStore, "", err)
	}
	plain, err := keycrypto.OpenBlob(s.key, aad, blob)
	if err != nil {
		return classify(ErrCorruptStore, "", err)
	}
	defer keycrypto.WipeKey(plain)
	priv, err := decodeAndValidatePasskey(plain, m)
	if err != nil {
		return err
	}
	defer keycrypto.WipeKey(priv)
	signer, wipeSigner, err := passkey.NewSigner(m.Passkey.Algorithm, priv)
	if err != nil {
		return ErrCorruptStore
	}
	defer wipeSigner()
	if err := ctx.Err(); err != nil {
		return err
	}
	scoped := &scopedSigner{inner: signer}
	scoped.active.Store(true)
	defer scoped.active.Store(false)
	metaCopy := *m.Passkey
	return fn(metaCopy, scoped)
}
