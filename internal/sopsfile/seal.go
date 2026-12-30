package sopsfile

import (
	"bytes"
	"crypto/rand"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/ProtonMail/go-crypto/openpgp"
	pgparmor "github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopspgp "github.com/getsops/sops/v3/pgp"
	yamlstore "github.com/getsops/sops/v3/stores/yaml"
	"go.yaml.in/yaml/v3"

	"github.com/damnedmaker/any-secrets/internal/domain"
)

const (
	// version is the sops version written into a file.
	version = "3.13.3"
	// maxRounds is the most times the output is written again until it is stable.
	maxRounds = 5
)

var encrypted = regexp.MustCompile(`^ENC\[AES256_GCM,data:[^,]+,iv:[^,]+,tag:[^,]+,type:(str|int|float|bool|time|comment)\]$`)

// Sealed is an encrypted file, with its new data key and its digest.
type Sealed struct {
	Content, DataKey, Digest []byte
	// LostComments is the number of comment lines of the loaded file that Content
	// does not hold because sops does not read or write them. Comments of
	// removed entries are not counted.
	LostComments int
}

// Seal encrypts the tree under a new data key to the recipients of k. Nothing of
// the old sops block is kept. The result is checked before it is returned.
func (f *File) Seal(k Keys, now time.Time) (s Sealed, err error) {
	code := domain.CodeInternal
	defer guard(&err, &code)
	internal := domain.Refuse(code)

	if !f.plain {
		return Sealed{}, internal
	}
	key := make([]byte, dataKeySize)
	if _, err := rand.Read(key); err != nil {
		return Sealed{}, internal
	}
	now = now.UTC().Truncate(time.Second)
	group, err := keyGroup(k, key, now)
	if err != nil {
		return Sealed{}, internal
	}
	out, settled, err := encrypt(f.tree.Branches[0], key, sops.Metadata{KeyGroups: []sops.KeyGroup{group}, UnencryptedSuffix: suffix, Version: version, LastModified: now})
	if err != nil {
		// A file that could not be sent back is the one refusal of the caller's
		// making.
		if domain.CodeOf(err) == domain.CodeTooLarge {
			return Sealed{}, domain.Refuse(domain.CodeTooLarge)
		}
		return Sealed{}, internal
	}
	digest, ok := verify(out, k, f.tree.Branches[0], settled)
	if !ok {
		return Sealed{}, internal
	}
	lost := f.lost + max(0, treeComments(f.tree.Branches[0])-treeComments(settled))
	return Sealed{Content: out, DataKey: key, Digest: digest, LostComments: lost}, nil
}

// keyGroup is the one key group: the tenant's age recipient and all PGP keys,
// each holding the data key.
func keyGroup(k Keys, key []byte, now time.Time) (sops.KeyGroup, error) {
	to := k.Identity.Recipient()
	enc, err := armored(key, func(w io.Writer) (io.WriteCloser, io.Closer, error) {
		a := armor.NewWriter(w)
		plain, err := age.Encrypt(a, to)
		return plain, a, err
	})
	if err != nil {
		return nil, err
	}
	group := sops.KeyGroup{&sopsage.MasterKey{Recipient: to.String(), EncryptedKey: enc}}
	for _, p := range k.PGP {
		enc, err := armored(key, func(w io.Writer) (io.WriteCloser, io.Closer, error) {
			a, err := pgparmor.Encode(w, "PGP MESSAGE", nil)
			if err != nil {
				return nil, nil, err
			}
			plain, err := openpgp.Encrypt(a, []*openpgp.Entity{p.entity}, nil, &openpgp.FileHints{IsBinary: true}, nil)
			return plain, a, err
		})
		if err != nil {
			return nil, err
		}
		group = append(group, &sopspgp.MasterKey{Fingerprint: p.Fingerprint, EncryptedKey: enc, CreationDate: now})
	}
	return group, nil
}

// armored writes key through the encrypting writer that open returns over its
// armor.
func armored(key []byte, open func(io.Writer) (io.WriteCloser, io.Closer, error)) (string, error) {
	var b bytes.Buffer
	plain, armor, err := open(&b)
	if err != nil {
		return "", err
	}
	if _, err := plain.Write(key); err != nil {
		return "", err
	}
	if err := plain.Close(); err != nil {
		return "", err
	}
	if err := armor.Close(); err != nil {
		return "", err
	}
	return b.String(), nil
}

// encrypt returns the file of the plain tree, and the tree with its comments
// where that file has them. A comment is bound to the map or
// list it was encrypted in, and writing YAML can move it to another one, where
// it no longer decrypts. So the tree is encrypted again with the comments where
// the written file has them, until none moves.
func encrypt(plain sops.TreeBranch, key []byte, meta sops.Metadata) ([]byte, sops.TreeBranch, error) {
	cipher := aes.NewCipher()
	for range maxRounds {
		tree := sops.Tree{Branches: sops.TreeBranches{clone(plain).(sops.TreeBranch)}, Metadata: meta}
		mac, err := tree.Encrypt(key, cipher)
		if err != nil {
			return nil, nil, err
		}
		if tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, key, meta.LastModified.Format(time.RFC3339)); err != nil {
			return nil, nil, err
		}
		out, written, err := emit(tree)
		if err != nil {
			return nil, nil, err
		}
		plaintexts := map[string]any{}
		pair(tree.Branches[0], plain, plaintexts)
		moved := restore(written, plaintexts).(sops.TreeBranch)
		if bytes.Equal(layout(moved), layout(plain)) {
			return out, moved, nil
		}
		plain = moved
	}
	return nil, nil, domain.Refuse(domain.CodeInternal)
}

// pair notes the plaintext of every ciphertext of a tree and the plain tree it
// was encrypted from.
func pair(enc, plain any, plaintexts map[string]any) {
	switch enc := enc.(type) {
	case sops.TreeBranch:
		for i, item := range plain.(sops.TreeBranch) {
			if _, ok := item.Key.(sops.Comment); ok {
				pair(enc[i].Key, item.Key, plaintexts)
				continue
			}
			pair(enc[i].Value, item.Value, plaintexts)
		}
	case []any:
		for i, item := range plain.([]any) {
			pair(enc[i], item, plaintexts)
		}
	case sops.Comment:
		pair(enc.Value, plain, plaintexts)
	case string:
		if enc != "" {
			plaintexts[enc] = plain
		}
	}
}

// restore puts the plaintexts back into a loaded tree, in place.
func restore(v any, plaintexts map[string]any) any {
	switch v := v.(type) {
	case sops.TreeBranch:
		for i, item := range v {
			if c, ok := item.Key.(sops.Comment); ok {
				if p, ok := plaintexts[c.Value].(sops.Comment); ok {
					v[i].Key = sops.Comment{Value: p.Value, Inline: c.Inline}
				}
				continue
			}
			v[i].Value = restore(item.Value, plaintexts)
		}
	case []any:
		for i := range v {
			v[i] = restore(v[i], plaintexts)
		}
	case sops.Comment:
		if p, ok := plaintexts[v.Value].(sops.Comment); ok {
			return sops.Comment{Value: p.Value, Inline: v.Inline}
		}
	case string:
		if p, ok := plaintexts[v]; ok {
			return p
		}
	}
	return v
}

func clone(v any) any {
	switch v := v.(type) {
	case sops.TreeBranch:
		out := slices.Clone(v)
		for i := range out {
			out[i].Value = clone(out[i].Value)
		}
		return out
	case []any:
		out := slices.Clone(v)
		for i := range out {
			out[i] = clone(out[i])
		}
		return out
	}
	return v
}

// emit writes the tree, loads it and writes it again until the bytes stay the
// same: comments can move in the first round. It also returns the tree as loaded
// from those bytes. Bytes that would be refused as too large are not loaded.
func emit(tree sops.Tree) ([]byte, sops.TreeBranch, error) {
	store := &yamlstore.Store{}
	out, err := store.EmitEncryptedFile(tree)
	if err != nil {
		return nil, nil, err
	}
	for range maxRounds {
		if _, err := parse(out); err != nil {
			return nil, nil, err
		}
		loaded, err := store.LoadEncryptedFile(out)
		if err != nil {
			return nil, nil, err
		}
		again, err := store.EmitEncryptedFile(loaded)
		if err != nil {
			return nil, nil, err
		}
		if bytes.Equal(out, again) {
			return out, loaded.Branches[0], nil
		}
		out = again
	}
	return nil, nil, domain.Refuse(domain.CodeInternal)
}

// verify is the output check: all values and comments are ciphertext, the
// recipients are those of k, and decrypting gives the edited values and every
// comment of the settled tree. It returns the digest of the output.
func verify(out []byte, k Keys, edited, settled sops.TreeBranch) ([]byte, bool) {
	doc, err := parse(out)
	if err != nil || !commentsEncrypted(doc) {
		return nil, false
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != metadataKey && !valuesEncrypted(root.Content[i+1]) {
			return nil, false
		}
	}
	// Load compares the recipients with those of k.
	f, err := Load(out, k)
	if err != nil || f.Decrypt() != nil {
		return nil, false
	}
	// A comment that does not decrypt stays as its ciphertext, so only the
	// layout with comments tells it apart.
	got := f.tree.Branches[0]
	return f.Digest(), bytes.Equal(content(got), content(edited)) && bytes.Equal(layout(got), layout(settled))
}

// valuesEncrypted reports whether every value below n that is not null or empty
// is ciphertext.
func valuesEncrypted(n *yaml.Node) bool {
	switch n.Kind {
	case yaml.ScalarNode:
		tag := n.ShortTag()
		return tag == "!!null" || tag == "!!str" && (n.Value == "" || encrypted.MatchString(n.Value))
	case yaml.MappingNode:
		for i := 1; i < len(n.Content); i += 2 {
			if !valuesEncrypted(n.Content[i]) {
				return false
			}
		}
		return true
	}
	return !slices.ContainsFunc(n.Content, func(c *yaml.Node) bool { return !valuesEncrypted(c) })
}

// commentsEncrypted reports whether every comment line on n and below it that is
// not empty is ciphertext.
func commentsEncrypted(n *yaml.Node) bool {
	for _, line := range commentLines(n) {
		if text := strings.TrimPrefix(line, "#"); text != "" && !encrypted.MatchString(text) {
			return false
		}
	}
	return !slices.ContainsFunc(n.Content, func(c *yaml.Node) bool { return !commentsEncrypted(c) })
}
