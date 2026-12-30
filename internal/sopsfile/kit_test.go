package sopsfile

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/ProtonMail/go-crypto/openpgp"
	pgparmor "github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopspgp "github.com/getsops/sops/v3/pgp"
	yamlstore "github.com/getsops/sops/v3/stores/yaml"
	"go.yaml.in/yaml/v3"

	"github.com/damnedmaker/any-secrets/internal/domain"
)

var now = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

// kit is one tenant with keys made for the test run.
type kit struct {
	keys    Keys
	private openpgp.EntityList
}

func newIdentity(t *testing.T) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	must(t, err)
	return id
}

func newPGP(t *testing.T) (PGPKey, *openpgp.Entity) {
	t.Helper()
	e, err := openpgp.NewEntity("team-a", "", "team-a@example.test", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	must(t, err)
	var b bytes.Buffer
	w, err := pgparmor.Encode(&b, openpgp.PublicKeyType, nil)
	must(t, err)
	must(t, e.Serialize(w))
	must(t, w.Close())
	k, err := ParsePGP(b.String())
	must(t, err)
	return k, e
}

func newKit(t *testing.T) kit {
	t.Helper()
	id, err := ParseAge(newIdentity(t).String())
	must(t, err)
	k, e := newPGP(t)
	return kit{keys: Keys{Identity: id, PGP: []PGPKey{k}}, private: openpgp.EntityList{e}}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// spec is a file under construction, with any metadata, recipients and data key.
type spec struct {
	data       string
	dataKey    []byte
	recipients []string
	wrapTo     age.Recipient
	pgp        []string
}

func random(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	must(t, err)
	return b
}

func ageEncrypt(t *testing.T, to age.Recipient, plain []byte) string {
	t.Helper()
	var b bytes.Buffer
	a := armor.NewWriter(&b)
	w, err := age.Encrypt(a, to)
	must(t, err)
	_, err = w.Write(plain)
	must(t, err)
	must(t, w.Close())
	must(t, a.Close())
	return b.String()
}

func (k kit) spec(t *testing.T) spec {
	t.Helper()
	return spec{
		data:       "a: text\nb: other\n",
		dataKey:    random(t, 32),
		recipients: []string{k.keys.Identity.Recipient().String()},
		wrapTo:     k.keys.Identity.Recipient(),
		pgp:        []string{k.keys.PGP[0].Fingerprint},
	}
}

func (s spec) build(t *testing.T) []byte {
	t.Helper()
	store := &yamlstore.Store{}
	branches, err := store.LoadPlainFile([]byte(s.data))
	must(t, err)
	var group sops.KeyGroup
	for _, r := range s.recipients {
		group = append(group, &sopsage.MasterKey{Recipient: r, EncryptedKey: ageEncrypt(t, s.wrapTo, s.dataKey)})
	}
	for _, fp := range s.pgp {
		group = append(group, &sopspgp.MasterKey{Fingerprint: fp, EncryptedKey: "unused", CreationDate: now})
	}
	tree := sops.Tree{Branches: branches, Metadata: sops.Metadata{KeyGroups: []sops.KeyGroup{group}, UnencryptedSuffix: "_unencrypted", Version: "3.13.3", LastModified: now}}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(s.dataKey, cipher)
	must(t, err)
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, s.dataKey, now.Format(time.RFC3339))
	must(t, err)
	out, err := store.EmitEncryptedFile(tree)
	must(t, err)
	return out
}

func parseNode(t *testing.T, content []byte) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	must(t, yaml.Unmarshal(content, &doc))
	return &doc
}

func emitNode(t *testing.T, doc *yaml.Node, indent int) []byte {
	t.Helper()
	var b bytes.Buffer
	e := yaml.NewEncoder(&b)
	e.SetIndent(indent)
	must(t, e.Encode(doc))
	must(t, e.Close())
	return b.Bytes()
}

// at is the value node under the keys and indexes of path, nil if absent.
func at(n *yaml.Node, path ...any) *yaml.Node {
	if n.Kind == yaml.DocumentNode {
		n = n.Content[0]
	}
	for _, p := range path {
		switch p := p.(type) {
		case int:
			n = n.Content[p]
		case string:
			i := keyIndex(n, p)
			if i < 0 {
				return nil
			}
			n = n.Content[i+1]
		}
	}
	return n
}

func keyIndex(m *yaml.Node, key string) int {
	for i := 0; i < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return i
		}
	}
	return -1
}

// setKey adds or replaces the key of the map at path with the value written as
// YAML; an empty value removes the key.
func setKey(t *testing.T, content []byte, key, value string, path ...any) []byte {
	t.Helper()
	doc := parseNode(t, content)
	m := at(doc, path...)
	if i := keyIndex(m, key); i >= 0 {
		m.Content = slices.Delete(m.Content, i, i+2)
	}
	if value != "" {
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, parseNode(t, []byte(value)).Content[0])
	}
	return emitNode(t, doc, 4)
}

func replace(t *testing.T, content []byte, old, with string) []byte {
	t.Helper()
	if !bytes.Contains(content, []byte(old)) {
		t.Fatalf("%q is not in the file", old)
	}
	return bytes.Replace(content, []byte(old), []byte(with), 1)
}

// skeleton seals a plain file.
func (k kit) skeleton(t *testing.T, plain string) Sealed {
	t.Helper()
	f, err := Skeleton([]byte(plain))
	must(t, err)
	s, err := f.Seal(k.keys, now)
	must(t, err)
	return s
}

// open loads and decrypts.
func (k kit) open(t *testing.T, content []byte) *File {
	t.Helper()
	f, err := Load(content, k.keys)
	must(t, err)
	must(t, f.Decrypt())
	return f
}

// edit applies the edits to a sealed file and seals it again.
func (k kit) edit(t *testing.T, content []byte, edits ...Edit) Sealed {
	t.Helper()
	f := k.open(t, content)
	must(t, f.Apply(edits))
	s, err := f.Seal(k.keys, now)
	must(t, err)
	return s
}

// read lists the values of a sealed file, one "path=type:value" line each, and
// its comments, one "path#text" line each, sorted.
func (k kit) read(t *testing.T, content []byte) (values, comments []string) {
	t.Helper()
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch v := v.(type) {
		case sops.TreeBranch:
			if len(v) == 0 {
				values = append(values, path+"={}")
			}
			for _, item := range v {
				if c, ok := item.Key.(sops.Comment); ok {
					comments = append(comments, path+"#"+c.Value)
					continue
				}
				walk(path+"."+item.Key.(string), item.Value)
			}
		case []any:
			if len(v) == 0 {
				values = append(values, path+"=[]")
			}
			i := 0
			for _, item := range v {
				if c, ok := item.(sops.Comment); ok {
					comments = append(comments, path+"#"+c.Value)
					continue
				}
				walk(fmt.Sprintf("%s.%d", path, i), item)
				i++
			}
		case time.Time:
			values = append(values, path+"=time:"+v.Format(time.RFC3339))
		default:
			values = append(values, fmt.Sprintf("%s=%T:%v", path, v, v))
		}
	}
	walk("", k.open(t, content).tree.Branches[0])
	slices.Sort(comments)
	return values, comments
}

// refusal is the error of loading and decrypting.
func (k kit) refusal(content []byte) error {
	f, err := Load(content, k.keys)
	if err != nil {
		return err
	}
	return f.Decrypt()
}

func wantCode(t *testing.T, err error, code domain.Code) {
	t.Helper()
	if got := domain.CodeOf(err); got != code {
		t.Fatalf("code %q, want %q", got, code)
	}
}

func pgpOpen(t *testing.T, enc string, keys openpgp.EntityList) []byte {
	t.Helper()
	block, err := pgparmor.Decode(strings.NewReader(enc))
	must(t, err)
	msg, err := openpgp.ReadMessage(block.Body, keys, nil, nil)
	must(t, err)
	plain, err := io.ReadAll(msg.UnverifiedBody)
	must(t, err)
	return plain
}
