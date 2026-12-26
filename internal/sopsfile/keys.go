// Package sopsfile edits one SOPS-encrypted YAML file. The file comes from an
// untrusted caller: every refusal is a fixed code, and no error or log line
// carries text of the file or of a library.
package sopsfile

import (
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/getsops/sops/v3/logging"
)

// Some loggers of sops print text of the file, such as its comments.
func init() {
	for _, l := range logging.Loggers {
		l.SetOutput(io.Discard)
	}
}

// PGPKey is one PGP public key that data keys are encrypted to.
type PGPKey struct {
	// Fingerprint is 40 upper case hex digits.
	Fingerprint string
	entity      *openpgp.Entity
}

var (
	errPGPKey = errors.New("not one armored PGP key that can encrypt and is not expired")
	errAgeKey = errors.New("not an age X25519 identity")
)

// ParsePGP reads exactly one armored PGP key that can encrypt and is not expired.
func ParsePGP(armored string) (PGPKey, error) {
	if strings.Count(armored, "-----BEGIN PGP") != 1 || !strings.Contains(armored, "-----BEGIN PGP PUBLIC KEY BLOCK-----") {
		return PGPKey{}, errPGPKey
	}
	ring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored))
	if err != nil || len(ring) != 1 || len(ring[0].PrimaryKey.Fingerprint) != 20 {
		return PGPKey{}, errPGPKey
	}
	if _, ok := ring[0].EncryptionKey(time.Now()); !ok {
		return PGPKey{}, errPGPKey
	}
	return PGPKey{Fingerprint: strings.ToUpper(hex.EncodeToString(ring[0].PrimaryKey.Fingerprint)), entity: ring[0]}, nil
}

// ParseAge reads one age identity. Its error never repeats the input.
func ParseAge(secret string) (*age.X25519Identity, error) {
	id, err := age.ParseX25519Identity(strings.TrimSpace(secret))
	if err != nil {
		return nil, errAgeKey
	}
	return id, nil
}

// Keys are the keys of one tenant: its own age identity and the PGP keys that
// must also be able to open its files.
type Keys struct {
	Identity *age.X25519Identity
	PGP      []PGPKey
}
