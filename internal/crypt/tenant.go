package crypt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"

	"github.com/damnedmaker/any-secrets/internal/domain"
)

// TenantKey is the random key of one tenant.
type TenantKey struct{ key []byte }

// NewTenantKey makes a random tenant key.
func NewTenantKey() *TenantKey {
	key := make([]byte, keySize)
	_, _ = rand.Read(key) // never fails: it ends the process instead
	return &TenantKey{key: key}
}

// Ref is the place of a stored value; a sealed value opens only there.
type Ref struct {
	Tenant   domain.TenantID
	SecretID string
	Key      string
	Version  int
}

// Seal encrypts plain for the place r.
func (k *TenantKey) Seal(r Ref, plain []byte) []byte {
	return seal(sub(k.key, "values"), plain, valueAAD(r))
}

// Open decrypts a value that Seal made for the same place.
func (k *TenantKey) Open(r Ref, sealed []byte) ([]byte, error) {
	return open(sub(k.key, "values"), sealed, valueAAD(r))
}

// FileMAC is what the register of returned files knows a data key by.
func (k *TenantKey) FileMAC(dataKey []byte) []byte {
	h := hmac.New(sha256.New, sub(k.key, "files"))
	h.Write(dataKey)
	return h.Sum(nil)
}
