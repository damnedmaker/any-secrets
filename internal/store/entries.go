package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"time"

	"github.com/szymonrychu/any-secrets/internal/domain"
)

// Origin says who made a secret.
type Origin string

// The origins.
const (
	OriginHelm      Origin = "helm"
	OriginGenerated Origin = "generated"
)

// Secret is one stored secret without its values.
type Secret struct {
	ID, Name, Description string
	Origin                Origin
	Version               int
	Author                string
	UpdatedAt             time.Time // set by the database on every write
	Keys                  []string  // sorted; read only, PutValue and DeleteValue change them
}

// Value is one sealed value of a secret.
type Value struct {
	Key     string
	Version int
	Charset string // empty for a value from helm
	Sealed  []byte
}

// Secrets lists the secrets of tenant t by name.
func (tx *Tx) Secrets(ctx context.Context, t domain.TenantID) ([]Secret, error) {
	return tx.secrets(ctx, "s.tenant_id = ?", string(t))
}

// Secret is the secret of tenant t called name.
func (tx *Tx) Secret(ctx context.Context, t domain.TenantID, name string) (Secret, error) {
	found, err := tx.secrets(ctx, "s.tenant_id = ? AND s.name = ?", string(t), name)
	if err != nil {
		return Secret{}, err
	}
	if len(found) == 0 {
		return Secret{}, domain.Refuse(domain.CodeNotFound)
	}
	return found[0], nil
}

// secrets reads the secrets and their key names in one statement, so both are of
// the same moment.
func (tx *Tx) secrets(ctx context.Context, where string, args ...any) ([]Secret, error) {
	type line struct {
		secret Secret
		key    sql.NullString
	}
	lines, err := collect(ctx, tx, func(s scanner) (line, error) {
		var l line
		err := s.Scan(&l.secret.ID, &l.secret.Name, &l.secret.Description, &l.secret.Origin,
			&l.secret.Version, &l.secret.Author, ts{&l.secret.UpdatedAt}, &l.key)
		return l, err
	}, `SELECT s.id, s.name, s.description, s.origin, s.version, s.author, s.updated_at, v.key_name
		FROM secrets s LEFT JOIN secret_values v ON v.secret_id = s.id
		WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	// Sorted here: the two databases collate names differently.
	slices.SortFunc(lines, func(a, b line) int {
		return cmp.Or(cmp.Compare(a.secret.Name, b.secret.Name), cmp.Compare(a.key.String, b.key.String))
	})
	var out []Secret
	for _, l := range lines {
		if len(out) == 0 || out[len(out)-1].ID != l.secret.ID {
			out = append(out, l.secret)
		}
		if l.key.Valid {
			out[len(out)-1].Keys = append(out[len(out)-1].Keys, l.key.String)
		}
	}
	return out, nil
}

// Values lists the values of a secret of tenant t by key name.
func (tx *Tx) Values(ctx context.Context, t domain.TenantID, secretID string) ([]Value, error) {
	out, err := collect(ctx, tx, func(s scanner) (Value, error) {
		var v Value
		err := s.Scan(&v.Key, &v.Version, &v.Charset, &v.Sealed)
		return v, err
	}, `SELECT v.key_name, v.version, v.charset, v.ciphertext
		FROM secret_values v JOIN secrets s ON s.id = v.secret_id
		WHERE s.tenant_id = ? AND s.id = ?`, string(t), secretID)
	slices.SortFunc(out, func(a, b Value) int { return cmp.Compare(a.Key, b.Key) })
	return out, err
}

// InsertSecret stores a new secret of tenant t; its values follow with PutValue.
func (tx *Tx) InsertSecret(ctx context.Context, t domain.TenantID, s Secret) error {
	_, err := tx.exec(ctx, `INSERT INTO secrets (id, tenant_id, name, description, origin, version, author, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, {now})`,
		s.ID, string(t), s.Name, s.Description, string(s.Origin), s.Version, s.Author)
	if isUnique(err) {
		return domain.Refuse(domain.CodeNameTaken)
	}
	return err
}

// UpdateSecret changes the description, version and author of the secret s.ID;
// its name and origin stay.
func (tx *Tx) UpdateSecret(ctx context.Context, t domain.TenantID, s Secret) error {
	return tx.changed(ctx, `UPDATE secrets SET description = ?, version = ?, author = ?, updated_at = {now}
		WHERE tenant_id = ? AND id = ?`, s.Description, s.Version, s.Author, string(t), s.ID)
}

// DeleteSecret removes a secret and its values.
func (tx *Tx) DeleteSecret(ctx context.Context, t domain.TenantID, secretID string) error {
	return tx.changed(ctx, "DELETE FROM secrets WHERE tenant_id = ? AND id = ?", string(t), secretID)
}

// PutValue stores the value of one key, replacing the one that was there.
func (tx *Tx) PutValue(ctx context.Context, t domain.TenantID, secretID string, v Value) error {
	return tx.changed(ctx, `INSERT INTO secret_values (secret_id, key_name, version, charset, ciphertext)
		SELECT id, ?, ?, ?, ? FROM secrets WHERE tenant_id = ? AND id = ?
		ON CONFLICT (secret_id, key_name)
		DO UPDATE SET version = excluded.version, charset = excluded.charset, ciphertext = excluded.ciphertext`,
		v.Key, v.Version, v.Charset, v.Sealed, string(t), secretID)
}

// DeleteValue removes one key of a secret.
func (tx *Tx) DeleteValue(ctx context.Context, t domain.TenantID, secretID, key string) error {
	return tx.changed(ctx, `DELETE FROM secret_values WHERE key_name = ?
		AND secret_id IN (SELECT id FROM secrets WHERE tenant_id = ? AND id = ?)`, key, string(t), secretID)
}

// changed runs a statement that must change a row: nothing changed means the
// tenant has no such thing.
func (tx *Tx) changed(ctx context.Context, q string, args ...any) error {
	n, err := tx.exec(ctx, q, args...)
	if err == nil && n == 0 {
		return domain.Refuse(domain.CodeNotFound)
	}
	return err
}
