package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/damnedmaker/any-secrets/internal/domain"
)

// FileDigest is the digest of the returned file whose data key has the HMAC
// keyHMAC; known is false when the tenant was given no such file.
func (tx *Tx) FileDigest(ctx context.Context, t domain.TenantID, keyHMAC []byte) (digest []byte, known bool, err error) {
	err = tx.row(ctx, "SELECT digest FROM written_files WHERE tenant_id = ? AND key_hmac = ?", string(t), keyHMAC).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return digest, err == nil, err
}

// PutFile registers a returned file; a registered one is never replaced.
func (tx *Tx) PutFile(ctx context.Context, t domain.TenantID, keyHMAC, digest []byte) error {
	_, err := tx.exec(ctx, "INSERT INTO written_files (tenant_id, key_hmac, digest, written_at) VALUES (?, ?, ?, {now})",
		string(t), keyHMAC, digest)
	return err
}
