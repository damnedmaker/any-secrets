// Package vault holds the stored secrets of every tenant: their values are
// sealed with the tenant's key and leave it only through Resolve.
package vault

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/damnedmaker/any-secrets/internal/crypt"
	"github.com/damnedmaker/any-secrets/internal/domain"
	"github.com/damnedmaker/any-secrets/internal/store"
)

var errWrongMaster = errors.New("the master key does not fit this database")

// Vault reads and changes the stored secrets.
type Vault struct {
	store   *store.Store
	keys    map[domain.TenantID]*crypt.TenantKey // fixed by Open
	tenants []domain.TenantID                    // the configured ones
}

// Open unwraps every stored tenant key with m and makes a key for each tenant
// that has none. When one stored key does not fit m, nothing is written.
func Open(ctx context.Context, st *store.Store, m *crypt.Master, tenants []domain.TenantID) (*Vault, error) {
	var keys map[domain.TenantID]*crypt.TenantKey
	err := st.Tx(ctx, func(tx *store.Tx) error {
		keys = map[domain.TenantID]*crypt.TenantKey{}
		rows, err := tx.TenantKeys(ctx)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if r.MasterKeyID != m.ID() {
				return errWrongMaster
			}
			k, err := m.Unwrap(r.Tenant, r.Wrapped)
			if err != nil {
				return errWrongMaster
			}
			keys[r.Tenant] = k
		}
		for _, t := range tenants {
			if keys[t] != nil {
				continue
			}
			k := crypt.NewTenantKey()
			if err := tx.PutTenantKey(ctx, store.TenantKeyRow{Tenant: t, MasterKeyID: m.ID(), Wrapped: m.Wrap(t, k)}); err != nil {
				return err
			}
			keys[t] = k
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &Vault{store: st, keys: keys, tenants: slices.Clone(tenants)}, nil
}

// TenantKey is the key of tenant t, nil for a tenant that has none.
func (v *Vault) TenantKey(t domain.TenantID) *crypt.TenantKey { return v.keys[t] }

// Resolved is a secret with its opened values.
type Resolved struct {
	Name    string
	Version int
	Values  map[string]string
}

// Check refuses with not_found unless tenant t has the secret name with all of
// keys. No value is opened.
func (v *Vault) Check(ctx context.Context, t domain.TenantID, name string, keys []string) error {
	return v.store.Read(ctx, func(tx *store.Tx) error {
		s, err := tx.Secret(ctx, t, name)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if !slices.Contains(s.Keys, k) {
				return domain.Refuse(domain.CodeNotFound)
			}
		}
		return nil
	})
}

// Resolve opens all values of the secret name of tenant t.
func (v *Vault) Resolve(ctx context.Context, t domain.TenantID, name string) (Resolved, error) {
	var out Resolved
	err := v.store.Read(ctx, func(tx *store.Tx) error {
		s, err := tx.Secret(ctx, t, name)
		if err != nil {
			return err
		}
		values, err := tx.Values(ctx, t, s.ID)
		if err != nil {
			return err
		}
		out = Resolved{Name: s.Name, Version: s.Version, Values: map[string]string{}}
		for _, val := range values {
			plain, err := v.open(t, s, val)
			if err != nil {
				return err
			}
			out.Values[val.Key] = string(plain)
		}
		return nil
	})
	if err != nil {
		return Resolved{}, err
	}
	return out, nil
}

// key is the key of tenant t, which must have one.
func (v *Vault) key(t domain.TenantID) (*crypt.TenantKey, error) {
	if k := v.keys[t]; k != nil {
		return k, nil
	}
	return nil, fmt.Errorf("tenant %s has no key", t)
}

func (v *Vault) open(t domain.TenantID, s store.Secret, val store.Value) ([]byte, error) {
	k, err := v.key(t)
	if err != nil {
		return nil, err
	}
	plain, err := k.Open(crypt.Ref{Tenant: t, SecretID: s.ID, Key: val.Key, Version: val.Version}, val.Sealed)
	if err != nil {
		return nil, fmt.Errorf("open key %s of secret %s: %w", val.Key, s.Name, err)
	}
	return plain, nil
}
