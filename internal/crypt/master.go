// Package crypt seals what the database stores: one key per tenant, wrapped by
// the master key, seals that tenant's values. The formats are what stored data
// was written with, so none of them may change.
package crypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/damnedmaker/any-secrets/internal/domain"
)

const (
	keySize = 32
	idSize  = 8
)

// Master is the key that wraps the tenant keys.
type Master struct{ key []byte }

// ParseMaster reads a master key file: base64 of exactly 32 bytes, white space
// around it ignored. The error does not hold the file.
func ParseMaster(b []byte) (*Master, error) {
	key, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b)))
	if err != nil || len(key) != keySize {
		return nil, errors.New("the master key must be the base64 of exactly 32 bytes")
	}
	return &Master{key: key}, nil
}

// ID names the master key, without telling anything about it.
func (m *Master) ID() string { return hex.EncodeToString(sub(m.key, "master-id")[:idSize]) }

// Wrap seals the key of tenant t.
func (m *Master) Wrap(t domain.TenantID, k *TenantKey) []byte {
	return seal(sub(m.key, "wrap"), k.key, m.wrapAAD(t))
}

// Unwrap opens a key that Wrap sealed for tenant t.
func (m *Master) Unwrap(t domain.TenantID, wrapped []byte) (*TenantKey, error) {
	key, err := open(sub(m.key, "wrap"), wrapped, m.wrapAAD(t))
	if err != nil {
		return nil, fmt.Errorf("unwrap the key of tenant %s: %w", t, err)
	}
	return &TenantKey{key: key}, nil
}

func (m *Master) wrapAAD(t domain.TenantID) []byte {
	return aad(format, "tenant-key", string(t), m.ID())
}

// sub derives the key for one use of key.
func sub(key []byte, name string) []byte {
	out, err := hkdf.Key(sha256.New, key, nil, "any-secrets/1/"+name, keySize)
	if err != nil {
		panic(err) // only for a length that HKDF cannot give
	}
	return out
}

func gcm(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // only for a key that is not an AES key size
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		panic(err) // only for a block that is not AES
	}
	return aead
}

// seal is nonce, ciphertext and tag.
func seal(key, plain, data []byte) []byte { return gcm(key).Seal(nil, nil, plain, data) }

func open(key, sealed, data []byte) ([]byte, error) { return gcm(key).Open(nil, nil, sealed, data) }
