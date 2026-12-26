package sopsfile

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopspgp "github.com/getsops/sops/v3/pgp"
	yamlstore "github.com/getsops/sops/v3/stores/yaml"
	"go.yaml.in/yaml/v3"

	"github.com/szymonrychu/any-secrets/internal/domain"
)

func TestRefusedFiles(t *testing.T) {
	k := newKit(t)
	other := newIdentity(t)
	otherPGP, _ := newPGP(t)
	good := k.spec(t)
	base := good.build(t)
	must(t, k.refusal(base))

	var requests atomic.Int32
	vault := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	t.Cleanup(vault.Close)

	with := func(change func(*spec)) []byte {
		s := k.spec(t)
		change(&s)
		return s.build(t)
	}
	block := func(key, value string) []byte { return setKey(t, base, key, value, "sops") }
	encrypt := func(value any, aad string) string {
		c, err := aes.NewCipher().Encrypt(value, good.dataKey, aad)
		must(t, err)
		return c
	}
	// The good file with something added, so that only the addition refuses it.
	plus := func(more string) []byte { return append(slices.Clone(base), more...) }
	levels := func(n int) []byte {
		return plus("x: " + strings.Repeat("[", n-1) + strings.Repeat("]", n-1) + "\n")
	}
	bomb := "w: &w [x,x,x,x,x,x,x,x,x]\nx: &x [*w,*w,*w,*w,*w,*w,*w,*w,*w]\ny: &y [*x,*x,*x,*x,*x,*x,*x,*x,*x]\nz: [*y,*y,*y,*y,*y,*y,*y,*y,*y]\n"

	for _, tc := range []struct {
		name    string
		content []byte
		code    domain.Code
	}{
		{"second age recipient", with(func(s *spec) { s.recipients = append(s.recipients, other.Recipient().String()) }), domain.CodeRecipientsRefused},
		{"other PGP fingerprint", with(func(s *spec) { s.pgp = []string{otherPGP.Fingerprint} }), domain.CodeRecipientsRefused},
		{"tenant recipient missing", with(func(s *spec) { s.recipients = []string{other.Recipient().String()} }), domain.CodeRecipientsRefused},
		{"same recipient twice", with(func(s *spec) { s.recipients = append(s.recipients, s.recipients[0]) }), domain.CodeRecipientsRefused},
		{"key_groups", block("key_groups", "[]"), domain.CodeRecipientsRefused},
		{"hc_vault", block("hc_vault", "[{vault_address: '"+vault.URL+"', engine_path: transit, key_name: k, created_at: '2030-01-02T03:04:05Z', enc: x}]"), domain.CodeRecipientsRefused},

		{"unencrypted_regex", block("unencrypted_regex", "^a"), domain.CodeRulesRefused},
		{"encrypted_regex", block("encrypted_regex", "^a"), domain.CodeRulesRefused},
		{"encrypted_suffix", block("encrypted_suffix", "_x"), domain.CodeRulesRefused},
		{"unencrypted_comment_regex", block("unencrypted_comment_regex", "^[^E]"), domain.CodeRulesRefused},
		{"encrypted_comment_regex", block("encrypted_comment_regex", "x"), domain.CodeRulesRefused},
		{"mac_only_encrypted", block("mac_only_encrypted", "true"), domain.CodeRulesRefused},
		{"rule in another spelling", block("Unencrypted_Regex", "^a"), domain.CodeRulesRefused},
		{"no suffix", block("unencrypted_suffix", ""), domain.CodeRulesRefused},
		{"other suffix", block("unencrypted_suffix", "_plain"), domain.CodeRulesRefused},
		{"key with the suffix", setKey(t, base, "x_unencrypted", "1"), domain.CodeRulesRefused},

		{"MAC missing", block("mac", ""), domain.CodeDecryptFailed},
		{"MAC changed", block("mac", "'"+encrypt("00", now.Format(time.RFC3339))+"'"), domain.CodeDecryptFailed},
		{"value changed", setKey(t, base, "a", "'"+encrypt("changed", "a:")+"'"), domain.CodeDecryptFailed},
		{"str to int on text", replace(t, base, "type:str]", "type:int]"), domain.CodeDecryptFailed},
		{"type bytes", replace(t, base, "type:str]", "type:bytes]"), domain.CodeDecryptFailed},
		{"age entry for another key", with(func(s *spec) { s.wrapTo = other.Recipient() }), domain.CodeDecryptFailed},
		{"16 byte data key", with(func(s *spec) { s.dataKey = random(t, 16) }), domain.CodeDecryptFailed},

		{"two documents", plus("---\nb: 1\n"), domain.CodeSeveralDocuments},
		{"second document empty", plus("---\n"), domain.CodeSeveralDocuments},

		{"alias bomb", plus(bomb), domain.CodeInvalidFile},
		{"anchor", plus("x: &x 1\n"), domain.CodeInvalidFile},
		{"duplicate key", plus("x: 1\nx: 2\n"), domain.CodeInvalidFile},
		{"33 levels", levels(33), domain.CodeInvalidFile},
		{"number as key", plus("x: {1: y}\n"), domain.CodeInvalidFile},

		{"too large", bytes.Repeat([]byte("a"), MaxFile+1), domain.CodeTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := k.refusal(tc.content)
			wantCode(t, err, tc.code)
			if tc.code == domain.CodeDecryptFailed && err.Error() != "decrypt_failed" {
				t.Fatalf("error text %q", err.Error())
			}
		})
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("the address in the file got %d requests", n)
	}
}

func TestKnownDataKeyIsReplaced(t *testing.T) {
	k := newKit(t)
	s := k.spec(t)
	out := k.edit(t, s.build(t), Edit{Path: []any{"c"}, Value: "inserted"})

	if bytes.Equal(out.DataKey, s.dataKey) {
		t.Fatal("the data key is the same")
	}
	doc := parseNode(t, out.Content)
	r, err := age.Decrypt(armor.NewReader(strings.NewReader(at(doc, "sops", "age", 0, "enc").Value)), k.keys.Identity)
	must(t, err)
	dataKey, err := io.ReadAll(r)
	must(t, err)
	for _, name := range []string{"a", "b", "c"} {
		ciphertext := at(doc, name).Value
		if _, err := aes.NewCipher().Decrypt(ciphertext, s.dataKey, name+":"); err == nil {
			t.Fatalf("the old data key opens %s", name)
		}
		if _, err := aes.NewCipher().Decrypt(ciphertext, dataKey, name+":"); err != nil {
			t.Fatalf("the tenant's identity does not open %s", name)
		}
	}
}

func TestDigestSeesMovedCiphertexts(t *testing.T) {
	k := newKit(t)
	sealed := k.skeleton(t, "vals:\n    - a\n    - b\nnum: \"12\"\n# note\nlast: z\na:\n    b: x\n")
	digest := func(k kit, content []byte) []byte {
		f, err := Load(content, k.keys)
		must(t, err)
		return f.Digest()
	}
	if !bytes.Equal(digest(k, sealed.Content), sealed.Digest) {
		t.Fatal("the digest of Seal is not the digest of Load")
	}
	change := func(f func(*yaml.Node)) []byte {
		doc := parseNode(t, sealed.Content)
		f(doc)
		return emitNode(t, doc, 4)
	}

	for name, content := range map[string][]byte{
		"two items swapped": change(func(d *yaml.Node) {
			c := at(d, "vals").Content
			c[0], c[1] = c[1], c[0]
		}),
		"one copied over the other": change(func(d *yaml.Node) {
			c := at(d, "vals").Content
			c[1] = c[0]
		}),
		"str to float": change(func(d *yaml.Node) {
			n := at(d, "num")
			n.Value = strings.Replace(n.Value, "type:str]", "type:float]", 1)
		}),
		"leaf moved to a joined key": setKey(t, setKey(t, sealed.Content, "a", ""), "a:b", "'"+at(parseNode(t, sealed.Content), "a", "b").Value+"'"),
		"comment removed": change(func(d *yaml.Node) {
			root := d.Content[0]
			var clear func(*yaml.Node)
			clear = func(n *yaml.Node) {
				n.HeadComment, n.LineComment, n.FootComment = "", "", ""
				for _, c := range n.Content {
					clear(c)
				}
			}
			clear(root)
		}),
	} {
		if bytes.Equal(digest(k, content), sealed.Digest) {
			t.Errorf("%s: the digest did not change", name)
		}
	}
	// The same leaf written again, not moved: the change above is its path.
	moved := setKey(t, sealed.Content, "a", "")
	moved = setKey(t, moved, "a", "{b: '"+at(parseNode(t, sealed.Content), "a", "b").Value+"'}")
	if !bytes.Equal(digest(k, moved), sealed.Digest) {
		t.Error("writing the same leaf again changed the digest")
	}

	if !bytes.Equal(digest(k, change(func(*yaml.Node) {})), sealed.Digest) {
		t.Error("the digest changed on an unchanged file")
	}
	if !bytes.Equal(digest(k, emitNode(t, parseNode(t, sealed.Content), 2)), sealed.Digest) {
		t.Error("the digest changed with the indentation")
	}

	// What updatekeys does: a new recipient list for the same data key, written
	// by sops' store again.
	added, _ := newPGP(t)
	store := &yamlstore.Store{}
	tree, err := store.LoadEncryptedFile(sealed.Content)
	must(t, err)
	tree.Metadata.KeyGroups = []sops.KeyGroup{append(tree.Metadata.KeyGroups[0], &sopspgp.MasterKey{Fingerprint: added.Fingerprint, EncryptedKey: "unused", CreationDate: now})}
	updated, err := store.EmitEncryptedFile(tree)
	must(t, err)
	wider := k
	wider.keys.PGP = append(slices.Clone(k.keys.PGP), added)
	if !bytes.Equal(digest(wider, updated), sealed.Digest) {
		t.Error("the digest changed with the recipient list")
	}
}
