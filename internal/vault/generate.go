package vault

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"maps"
	"math/big"
	"slices"

	"github.com/damnedmaker/any-secrets/internal/crypt"
	"github.com/damnedmaker/any-secrets/internal/domain"
	"github.com/damnedmaker/any-secrets/internal/store"
)

const (
	maxKeys = 32
	// maxGenerated bounds the secrets a tenant may generate: a search reads and
	// answers with all of them.
	maxGenerated  = 500
	minLength     = 16
	maxLength     = 128
	defaultLength = 32
	defaultSet    = "alnum"
)

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// charsets are the characters a generated value is made of, by name.
var charsets = map[string]string{
	defaultSet: alnum,
	"hex":      "0123456789abcdef",
	"base64":   alnum + "+/",
}

// KeySpec says how to make one value; the zero value is 32 characters of alnum.
type KeySpec struct {
	Length  int
	Charset string
}

// Generate stores a new secret with random values.
func (v *Vault) Generate(ctx context.Context, p domain.Principal, name, description string, keys map[string]KeySpec) (Info, error) {
	switch {
	case !domain.ValidName(name):
		return Info{}, domain.RefuseAt(domain.CodeInvalidInput, "name")
	case !domain.ValidDescription(description):
		return Info{}, domain.RefuseAt(domain.CodeInvalidInput, "description")
	case len(keys) < 1 || len(keys) > maxKeys:
		return Info{}, domain.RefuseAt(domain.CodeInvalidInput, "keys")
	}
	specs := map[string]KeySpec{}
	for key, spec := range keys {
		spec = KeySpec{Length: cmp.Or(spec.Length, defaultLength), Charset: cmp.Or(spec.Charset, defaultSet)}
		if !domain.ValidName(key) || spec.Length < minLength || spec.Length > maxLength || charsets[spec.Charset] == "" {
			return Info{}, domain.RefuseAt(domain.CodeInvalidInput, "keys")
		}
		specs[key] = spec
	}
	tenantKey, err := v.key(p.TenantID)
	if err != nil {
		return Info{}, err
	}
	s := store.Secret{ID: newID(), Name: name, Description: description, Origin: store.OriginGenerated, Version: 1, Author: p.By()}
	var out Info
	err = v.store.Tx(ctx, func(tx *store.Tx) error {
		if err := roomForGenerated(ctx, tx, p.TenantID); err != nil {
			return err
		}
		if err := tx.InsertSecret(ctx, p.TenantID, s); err != nil {
			return err
		}
		for _, key := range slices.Sorted(maps.Keys(specs)) {
			if err := putRandom(ctx, tx, tenantKey, p.TenantID, s, key, specs[key]); err != nil {
				return err
			}
		}
		stored, err := tx.Secret(ctx, p.TenantID, name)
		out = info(stored)
		return err
	})
	if err != nil {
		return Info{}, err
	}
	return out, nil
}

// roomForGenerated refuses a tenant that has maxGenerated generated secrets.
func roomForGenerated(ctx context.Context, tx *store.Tx, t domain.TenantID) error {
	all, err := tx.Secrets(ctx, t)
	if err != nil {
		return err
	}
	n := 0
	for _, s := range all {
		if s.Origin == store.OriginGenerated {
			n++
		}
	}
	if n >= maxGenerated {
		return domain.RefuseAt(domain.CodeTooLarge, "name")
	}
	return nil
}

// Regenerate gives the named keys of a generated secret new values of the same
// length and charset.
func (v *Vault) Regenerate(ctx context.Context, p domain.Principal, name string, keys []string) (Info, error) {
	if len(keys) == 0 {
		return Info{}, domain.RefuseAt(domain.CodeInvalidInput, "keys")
	}
	keys = slices.Compact(slices.Sorted(slices.Values(keys)))
	var out Info
	err := v.store.Tx(ctx, func(tx *store.Tx) error {
		s, err := generated(ctx, tx, p.TenantID, name)
		if err != nil {
			return err
		}
		tenantKey, err := v.key(p.TenantID)
		if err != nil {
			return err
		}
		values, err := tx.Values(ctx, p.TenantID, s.ID)
		if err != nil {
			return err
		}
		s.Version++
		s.Author = p.By()
		for _, key := range keys {
			i := slices.IndexFunc(values, func(val store.Value) bool { return val.Key == key })
			if i < 0 {
				return domain.Refuse(domain.CodeNotFound)
			}
			// The length is not stored: it is that of the value there is.
			old, err := v.open(p.TenantID, s, values[i])
			if err != nil {
				return err
			}
			if err := putRandom(ctx, tx, tenantKey, p.TenantID, s, key, KeySpec{Length: len(old), Charset: values[i].Charset}); err != nil {
				return err
			}
		}
		if err := tx.UpdateSecret(ctx, p.TenantID, s); err != nil {
			return err
		}
		stored, err := tx.Secret(ctx, p.TenantID, name)
		out = info(stored)
		return err
	})
	if err != nil {
		return Info{}, err
	}
	return out, nil
}

// Delete removes a generated secret and returns what it was.
func (v *Vault) Delete(ctx context.Context, p domain.Principal, name string) (Info, error) {
	var out Info
	err := v.store.Tx(ctx, func(tx *store.Tx) error {
		s, err := generated(ctx, tx, p.TenantID, name)
		if err != nil {
			return err
		}
		out = info(s)
		return tx.DeleteSecret(ctx, p.TenantID, s.ID)
	})
	if err != nil {
		return Info{}, err
	}
	return out, nil
}

// generated is the secret called name, which callers may change only when it did
// not come from helm.
func generated(ctx context.Context, tx *store.Tx, t domain.TenantID, name string) (store.Secret, error) {
	s, err := tx.Secret(ctx, t, name)
	if err == nil && s.Origin == store.OriginHelm {
		err = domain.Refuse(domain.CodeHelmOwned)
	}
	return s, err
}

// putRandom stores a new random value of key, written at the version of s.
func putRandom(ctx context.Context, tx *store.Tx, tenantKey *crypt.TenantKey, t domain.TenantID, s store.Secret, key string, spec KeySpec) error {
	plain, err := random(spec)
	if err != nil {
		return err
	}
	sealed := tenantKey.Seal(crypt.Ref{Tenant: t, SecretID: s.ID, Key: key, Version: s.Version}, plain)
	return tx.PutValue(ctx, t, s.ID, store.Value{Key: key, Version: s.Version, Charset: spec.Charset, Sealed: sealed})
}

// random draws every character on its own with rand.Int, which has no modulo
// bias.
func random(spec KeySpec) ([]byte, error) {
	set := charsets[spec.Charset]
	out := make([]byte, spec.Length)
	for i := range out {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return nil, err
		}
		out[i] = set[n.Int64()]
	}
	return out, nil
}

// newID is a secret id: 128 random bits, so none is used twice.
func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b) // never fails: it ends the process instead
	return hex.EncodeToString(b)
}
