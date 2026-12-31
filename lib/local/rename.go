package local

import (
	"context"
	"database/sql"
	"errors"

	keycrypto "github.com/lidessen/keyref/proto/crypto"
)

// ErrEntryExists means that a create-only write or rename would overwrite an
// existing entry.
var ErrEntryExists = errors.New("destination ref already exists")

// Rename atomically changes an entry's ref in this vault. It preserves the
// value and existing metadata, including execution policy, and fails if the
// destination exists. Legacy source refs are accepted, but newRef must be valid.
func (s *Store) Rename(ctx context.Context, oldRef, newRef string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return ErrClosed
	}
	if s.readOnly {
		return ErrReadOnly
	}
	if !ValidRef(newRef) || oldRef == newRef {
		return ErrInvalidRef
	}
	oldID, err := s.entryID(oldRef)
	if err != nil {
		return err
	}
	newID, err := s.entryID(newRef)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not start a rename", err)
	}
	defer tx.Rollback()
	// Reserve the writer before reading either row. Failure rolls the
	// budget increment back together with the rest of the transaction.
	res, err := tx.ExecContext(ctx, "UPDATE metadata SET writes=writes+1 WHERE writes < ?", writeCap)
	if err != nil {
		return writeBudgetError(ctx, tx, "writes < ?", []any{writeCap}, err)
	}
	count, err := res.RowsAffected()
	if err != nil {
		return sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not count the rename", err)
	}
	if count != 1 {
		return writeBudgetError(ctx, tx, "writes < ?", []any{writeCap}, nil)
	}

	var blob, metaBlob []byte
	var metaNull bool
	err = tx.QueryRowContext(ctx,
		"SELECT substr(blob,1,?),substr(meta,1,?),meta IS NULL FROM entries WHERE id=?",
		maxValue+29, maxMeta+1, oldID).Scan(&blob, &metaBlob, &metaNull)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not read the source entry", err)
	}
	var exists bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM entries WHERE id=?)", newID).Scan(&exists); err != nil {
		return sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not check the destination entry", err)
	}
	if exists {
		return ErrEntryExists
	}

	// Both ciphertexts authenticate the row ID, so moving them requires
	// resealing them under the new ID. Values never leave the store API.
	m := &Meta{V: 1, Ref: newRef, Incomplete: true, Policy: Policy{AllowedHosts: []string{}}}
	if !metaNull {
		m, err = s.openMeta(oldID, metaBlob)
		if err != nil || m.Ref != oldRef {
			return ErrCorruptStore
		}
		m.Ref = newRef
	}
	if len(blob) <= 28 || len(blob) > maxValue+28 {
		return ErrCorruptStore
	}
	oldAAD, err := keycrypto.SecretAAD(s.id, oldID)
	if err != nil {
		return ErrInvalidStore
	}
	plain, err := keycrypto.OpenBlob(s.key, oldAAD, blob)
	if err != nil {
		return classify(ErrCorruptStore, "", err)
	}
	defer keycrypto.WipeKey(plain)
	if metaNull && looksLikeSSHPayload(plain) {
		return ErrCorruptStore
	}
	if m.Type != "passkey" && looksLikePasskeyPayload(plain) {
		return ErrCorruptStore
	}
	if m.Type == "login" {
		username, value, err := decodeLogin(plain, m)
		keycrypto.WipeKey(username)
		keycrypto.WipeKey(value)
		if err != nil {
			return err
		}
	} else if m.Type == "ssh" {
		cred, err := decodeSSH(plain, m)
		if err != nil {
			return err
		}
		cred.wipe()
	} else if m.Type == "passkey" {
		priv, err := decodeAndValidatePasskey(plain, m)
		if err != nil {
			return err
		}
		keycrypto.WipeKey(priv)
	} else if m.Incomplete {
		m.Masked, m.Bytes = Mask(plain), len(plain)
	} else if m.Bytes != len(plain) {
		return ErrCorruptStore
	}

	newMeta, err := s.sealMeta(newID, m)
	if err != nil {
		return err
	}
	if len(newMeta) > maxMeta {
		return ErrMetaTooLarge
	}
	newAAD, err := keycrypto.SecretAAD(s.id, newID)
	if err != nil {
		return ErrInvalidStore
	}
	newBlob, err := keycrypto.SealBlob(s.key, newAAD, plain)
	if err != nil {
		return classify(ErrInvalidStore, "", err)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE entries SET id=?,meta=?,blob=? WHERE id=?", newID, newMeta, newBlob, oldID); err != nil {
		return sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not rename the entry", err)
	}
	if err := tx.Commit(); err != nil {
		return sqlFailure(ctx, ErrInvalidStore, "invalid local vault: could not commit the rename", err)
	}
	return nil
}
