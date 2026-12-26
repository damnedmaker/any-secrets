package sopsfile

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/getsops/sops/v3"
)

// Kinds of a leaf.
const (
	kindValue     = "v"
	kindComment   = "c"
	kindNull      = "n"
	kindEmptyMap  = "m"
	kindEmptyList = "l"
)

// leaves calls emit for every leaf of the tree in file order, with its path: "k"
// plus the key, or "i" plus the position among all entries of the parent. With
// comments false they are left out, also from the positions.
func leaves(v any, path []string, comments bool, emit func(kind string, path []string, v any)) {
	switch v := v.(type) {
	case sops.TreeBranch:
		if !comments {
			v = slices.DeleteFunc(slices.Clone(v), func(item sops.TreeItem) bool {
				_, ok := item.Key.(sops.Comment)
				return ok
			})
		}
		if len(v) == 0 && len(path) > 0 {
			emit(kindEmptyMap, path, nil)
		}
		for i, item := range v {
			if c, ok := item.Key.(sops.Comment); ok {
				emit(kindComment, append(path, position(i)), c.Value)
				continue
			}
			leaves(item.Value, append(path, "k"+fmt.Sprint(item.Key)), comments, emit)
		}
	case []any:
		if !comments {
			v = slices.DeleteFunc(slices.Clone(v), func(item any) bool {
				_, ok := item.(sops.Comment)
				return ok
			})
		}
		if len(v) == 0 {
			emit(kindEmptyList, path, nil)
		}
		for i, item := range v {
			leaves(item, append(path, position(i)), comments, emit)
		}
	case sops.Comment:
		emit(kindComment, path, v.Value)
	case nil:
		emit(kindNull, path, nil)
	default:
		emit(kindValue, path, v)
	}
}

func position(i int) string { return "i" + string(binary.BigEndian.AppendUint32(nil, uint32(i))) }

// record is kind, number of path parts, the parts and the value, each behind its
// length, so that no two different trees give the same bytes.
func record(b []byte, kind string, path []string, value []byte) []byte {
	field := func(s []byte) {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	field([]byte(kind))
	field(binary.BigEndian.AppendUint32(nil, uint32(len(path))))
	for _, p := range path {
		field([]byte(p))
	}
	field(value)
	return b
}

// digest is SHA-256 over the leaves of a loaded, still encrypted tree: the value
// is the whole ENC[...] text, so ciphertext and type are both covered.
func digest(tree sops.TreeBranch) []byte {
	var b []byte
	leaves(tree, nil, true, func(kind string, path []string, v any) {
		s, ok := v.(string)
		if !ok && v != nil {
			// Only a file that will not decrypt holds such a value.
			s = fmt.Sprintf("%T:%v", v, v)
		}
		b = record(b, kind, path, []byte(s))
	})
	sum := sha256.Sum256(b)
	return sum[:]
}

// layout is every place of a decrypted tree, comments included, with what is
// there.
func layout(tree sops.TreeBranch) []byte { return records(tree, true) }

// content is what a decrypted tree says without its comments: places, types and
// values.
func content(tree sops.TreeBranch) []byte { return records(tree, false) }

func records(tree sops.TreeBranch, comments bool) []byte {
	var b []byte
	leaves(tree, nil, comments, func(kind string, path []string, v any) {
		var value []byte
		if v != nil {
			// The type is part of the content; a value sops cannot turn into
			// bytes did not get through encryption.
			raw, _ := sops.ToBytes(v)
			value = append(fmt.Appendf(nil, "%T:", v), raw...)
		}
		b = record(b, kind, path, value)
	})
	return b
}
