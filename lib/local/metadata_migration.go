package local

import (
	"context"
	"encoding/json"

	keycrypto "github.com/lidessen/keyref/proto/crypto"
)

// MetadataSchemaVersion is the local vault's SQLite user_version.
const MetadataSchemaVersion = 2
const setLocalMetadataVersion = "PRAGMA user_version = 2"

// Migrate only encrypted metadata. Preserve missing metadata on pre-meta
// rows and leave value ciphertext and the value write budget untouched.
func (s *Store) migrateExpectedCommands() error {
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version >= MetadataSchemaVersion {
		return err
	}
	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Recheck under the write reservation in case another opener migrated first.
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	defer conn.ExecContext(ctx, "ROLLBACK")
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil || version >= MetadataSchemaVersion {
		return err
	}
	rows, err := conn.QueryContext(ctx, "SELECT id, substr(meta,1,?) FROM entries WHERE length(meta) > 0", maxMeta+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	type update struct {
		id   string
		blob []byte
	}
	var updates []update
	for rows.Next() {
		var row update
		if err := rows.Scan(&row.id, &row.blob); err != nil {
			return err
		}
		blob, err := s.renameExpectedCommands(row.id, row.blob)
		if err != nil {
			return err
		}
		if blob != nil {
			updates = append(updates, update{row.id, blob})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, row := range updates {
		if _, err := conn.ExecContext(ctx, "UPDATE entries SET meta=? WHERE id=?", row.blob, row.id); err != nil {
			return err
		}
	}
	if _, err := conn.ExecContext(ctx, setLocalMetadataVersion); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "COMMIT")
	return err
}

func (s *Store) renameExpectedCommands(id string, blob []byte) ([]byte, error) {
	if len(blob) < 28 || len(blob) > maxMeta {
		return nil, ErrCorruptStore
	}
	aad, err := keycrypto.MetaAAD(s.id, id)
	if err != nil {
		return nil, err
	}
	raw, err := keycrypto.OpenBlob(s.metaKey, aad, blob)
	if err != nil {
		return nil, err
	}
	defer keycrypto.WipeKey(raw)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	var policy map[string]json.RawMessage
	if src, ok := fields["policy"]; ok {
		if err := json.Unmarshal(src, &policy); err != nil {
			return nil, err
		}
	}
	legacy, exists := policy["allowCommands"]
	if !exists {
		return nil, nil
	}
	if _, exists := policy["expectedCommands"]; !exists {
		policy["expectedCommands"] = legacy
	}
	delete(policy, "allowCommands")
	fields["policy"], err = json.Marshal(policy)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	defer keycrypto.WipeKey(data)
	updated, err := keycrypto.SealBlob(s.metaKey, aad, data)
	if err == nil && len(updated) > maxMeta {
		return nil, ErrMetaTooLarge
	}
	return updated, err
}
