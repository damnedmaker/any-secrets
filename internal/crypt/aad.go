package crypt

import (
	"encoding/binary"
	"strconv"
)

// format is the version of the associated data, its first field.
const format = "1"

// aad joins fields, each behind its length, so that no two field lists give the
// same bytes.
func aad(fields ...string) []byte {
	var out []byte
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

// valueAAD binds a sealed value to its place.
func valueAAD(r Ref) []byte {
	return aad(format, "value", string(r.Tenant), r.SecretID, r.Key, strconv.Itoa(r.Version))
}
