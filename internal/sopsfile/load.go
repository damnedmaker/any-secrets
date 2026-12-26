package sopsfile

import (
	"crypto/subtle"
	"io"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	yamlstore "github.com/getsops/sops/v3/stores/yaml"

	"github.com/szymonrychu/any-secrets/internal/domain"
)

// dataKeySize is the size of a data key: AES-256.
const dataKeySize = 32

// File is one loaded file.
type File struct {
	tree    sops.Tree
	dataKey []byte
	digest  []byte
	// lost is the number of comments of the file that sops did not read.
	lost int
	// plain says that the tree holds no ciphertext: it is a skeleton, or was
	// decrypted and its MAC matched.
	plain bool
}

// DataKey is the data key the file was encrypted with, nil for a skeleton.
func (f *File) DataKey() []byte { return f.dataKey }

// Digest covers the encrypted values and comments of the loaded file and their
// places, nil for a skeleton.
func (f *File) Digest() []byte { return f.digest }

// guard turns a panic of a library into the refusal *code.
func guard(err *error, code *domain.Code) {
	if recover() != nil {
		*err = domain.Refuse(*code)
	}
}

// Load runs checks 1 to 4 on an encrypted file and gets its data key with the
// tenant's age identity. Nothing is decrypted.
func Load(content []byte, k Keys) (f *File, err error) {
	code := domain.CodeInvalidFile
	defer guard(&err, &code)

	doc, err := parse(content)
	if err != nil {
		return nil, err
	}
	root := doc.Content[0]
	enc, err := checkBlock(value(root, metadataKey), k)
	if err != nil {
		return nil, err
	}
	if hasSuffixKey(root, true) {
		return nil, domain.Refuse(domain.CodeRulesRefused)
	}
	tree, err := (&yamlstore.Store{}).LoadEncryptedFile(content)
	if err != nil || len(tree.Branches) != 1 {
		return nil, domain.Refuse(domain.CodeInvalidFile)
	}
	key, ok := openDataKey(enc, k.Identity)
	if !ok {
		return nil, domain.Refuse(domain.CodeDecryptFailed)
	}
	code = domain.CodeDecryptFailed
	lost := max(0, sourceComments(content, doc)-treeComments(tree.Branches[0]))
	return &File{tree: tree, dataKey: key, digest: digest(tree.Branches[0]), lost: lost}, nil
}

// openDataKey asks no sops key service: only age with this identity is tried, so
// nothing in the file can cause a network call or run a program.
func openDataKey(enc string, id *age.X25519Identity) ([]byte, bool) {
	r, err := age.Decrypt(armor.NewReader(strings.NewReader(enc)), id)
	if err != nil {
		return nil, false
	}
	key, err := io.ReadAll(io.LimitReader(r, dataKeySize+1))
	return key, err == nil && len(key) == dataKeySize
}

// Skeleton runs checks 1 to 3 on a plain file that is to be encrypted.
func Skeleton(content []byte) (f *File, err error) {
	code := domain.CodeInvalidFile
	defer guard(&err, &code)

	doc, err := parse(content)
	if err != nil {
		return nil, err
	}
	root := doc.Content[0]
	if value(root, metadataKey) != nil {
		return nil, domain.Refuse(domain.CodeInvalidFile)
	}
	if hasSuffixKey(root, true) {
		return nil, domain.Refuse(domain.CodeRulesRefused)
	}
	branches, err := (&yamlstore.Store{}).LoadPlainFile(content)
	if err != nil || len(branches) != 1 || !sealable(branches[0]) {
		return nil, domain.Refuse(domain.CodeInvalidFile)
	}
	lost := max(0, sourceComments(content, doc)-treeComments(branches[0]))
	return &File{tree: sops.Tree{Branches: branches}, plain: true, lost: lost}, nil
}

// sealable reports whether sops can encrypt the values of a plain tree and give
// them back. It cannot take an integer above int64, and it turns an empty comment
// in a list into an empty string item.
func sealable(v any) bool {
	switch v := v.(type) {
	case sops.TreeBranch:
		return !slices.ContainsFunc(v, func(item sops.TreeItem) bool { return !sealable(item.Value) })
	case []any:
		return !slices.ContainsFunc(v, func(item any) bool {
			c, ok := item.(sops.Comment)
			return ok && c.Value == "" || !sealable(item)
		})
	case nil, string, int, bool, float64, time.Time, sops.Comment:
		return true
	}
	return false
}

// Decrypt decrypts the values and checks the MAC. Every failure is the same
// refusal: the errors of sops quote plaintext and hashes of it.
func (f *File) Decrypt() (err error) {
	code := domain.CodeDecryptFailed
	defer guard(&err, &code)

	if f.plain {
		return nil
	}
	refused := domain.Refuse(code)
	cipher := aes.NewCipher()
	computed, err := f.tree.Decrypt(f.dataKey, cipher)
	if err != nil {
		return refused
	}
	stored, err := cipher.Decrypt(f.tree.Metadata.MessageAuthenticationCode, f.dataKey, f.tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		return refused
	}
	mac, ok := stored.(string)
	if !ok || subtle.ConstantTimeCompare([]byte(mac), []byte(computed)) != 1 {
		return refused
	}
	f.plain = true
	return nil
}
