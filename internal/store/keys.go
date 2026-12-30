package store

import (
	"context"

	"github.com/damnedmaker/any-secrets/internal/domain"
)

// TenantKeyRow is the stored, wrapped key of one tenant.
type TenantKeyRow struct {
	Tenant      domain.TenantID
	MasterKeyID string
	Wrapped     []byte
}

// TenantKeys lists the keys of all tenants.
func (tx *Tx) TenantKeys(ctx context.Context) ([]TenantKeyRow, error) {
	return collect(ctx, tx, func(s scanner) (TenantKeyRow, error) {
		var r TenantKeyRow
		err := s.Scan(&r.Tenant, &r.MasterKeyID, &r.Wrapped)
		return r, err
	}, "SELECT tenant_id, master_key_id, wrapped_key FROM tenant_keys ORDER BY tenant_id")
}

// PutTenantKey stores the key of a tenant that has none; it never replaces one.
func (tx *Tx) PutTenantKey(ctx context.Context, r TenantKeyRow) error {
	_, err := tx.exec(ctx, "INSERT INTO tenant_keys (tenant_id, master_key_id, wrapped_key) VALUES (?, ?, ?)",
		string(r.Tenant), r.MasterKeyID, r.Wrapped)
	return err
}
