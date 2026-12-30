package fileedit

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	pgparmor "github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/getsops/sops/v3/aes"
	yamlstore "github.com/getsops/sops/v3/stores/yaml"
	"go.yaml.in/yaml/v3"

	"filippo.io/age"

	"github.com/damnedmaker/any-secrets/internal/config"
	"github.com/damnedmaker/any-secrets/internal/crypt"
	"github.com/damnedmaker/any-secrets/internal/domain"
	"github.com/damnedmaker/any-secrets/internal/sopsfile"
	"github.com/damnedmaker/any-secrets/internal/store"
	"github.com/damnedmaker/any-secrets/internal/vault"
)

const (
	teamA     domain.TenantID = "team-a"
	teamB     domain.TenantID = "team-b"
	publicURL                 = "https://secrets.example.test"
)

var (
	ctx   = context.Background()
	alice = domain.Principal{Subject: "sub-a", Name: "alice", TenantID: teamA}
	bob   = domain.Principal{Subject: "sub-b", Name: "bob", TenantID: teamB}
)

type env struct {
	svc   *Service
	db    string
	store *store.Store
	vault *vault.Vault
	keys  map[domain.TenantID]sopsfile.Keys

	mu      sync.Mutex
	entries []Entry
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newKeys(t *testing.T) sopsfile.Keys {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	must(t, err)
	e, err := openpgp.NewEntity("team", "", "team@example.test", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	must(t, err)
	var b bytes.Buffer
	w, err := pgparmor.Encode(&b, openpgp.PublicKeyType, nil)
	must(t, err)
	must(t, e.Serialize(w))
	must(t, w.Close())
	pgp, err := sopsfile.ParsePGP(b.String())
	must(t, err)
	return sopsfile.Keys{Identity: id, PGP: []sopsfile.PGPKey{pgp}}
}

func setup(t *testing.T) *env {
	t.Helper()
	db := filepath.Join(t.TempDir(), "a.db")
	st, err := store.Open(ctx, config.Database{Driver: "sqlite", URL: "file:" + db})
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	m, err := crypt.ParseMaster([]byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("m"), 32))))
	must(t, err)
	v, err := vault.Open(ctx, st, m, []domain.TenantID{teamA, teamB})
	must(t, err)
	e := &env{db: db, store: st, vault: v, keys: map[domain.TenantID]sopsfile.Keys{teamA: newKeys(t), teamB: newKeys(t)}}
	e.svc = New(st, v, e.keys, publicURL, func(entry Entry) {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.entries = append(e.entries, entry)
	})
	return e
}

func (e *env) last(t *testing.T) Entry {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.entries) == 0 {
		t.Fatal("no audit entry")
	}
	return e.entries[len(e.entries)-1]
}

// put stores a secret with values the test knows.
func (e *env) put(t *testing.T, tenant domain.TenantID, name string, values map[string]string) {
	t.Helper()
	id := "id-" + string(tenant) + "-" + name
	must(t, e.store.Tx(ctx, func(tx *store.Tx) error {
		if err := tx.InsertSecret(ctx, tenant, store.Secret{ID: id, Name: name, Origin: "helm", Version: 1, Author: "test", UpdatedAt: time.Now()}); err != nil {
			return err
		}
		for k, v := range values {
			sealed := e.vault.TenantKey(tenant).Seal(crypt.Ref{Tenant: tenant, SecretID: id, Key: k, Version: 1}, []byte(v))
			if err := tx.PutValue(ctx, tenant, id, store.Value{Key: k, Version: 1, Sealed: sealed}); err != nil {
				return err
			}
		}
		return nil
	}))
}

func set(secret, key string, path ...any) Spec {
	return Spec{Op: "set", Path: path, Secret: secret, Key: key}
}

func remove(path ...any) Spec { return Spec{Op: "remove", Path: path} }

// create encrypts a plain skeleton through the service.
func (e *env) create(t *testing.T, p domain.Principal, skeleton string, edits ...Spec) []byte {
	t.Helper()
	out, _, err := e.svc.Edit(ctx, p, Request{Create: true, Edits: edits}, []byte(skeleton))
	must(t, err)
	return out
}

// decrypt reads a file of the tenant of p, with keys the test holds.
func (e *env) decrypt(t *testing.T, p domain.Principal, content []byte) map[string]any {
	t.Helper()
	f, err := sopsfile.Load(content, e.keys[p.TenantID])
	must(t, err)
	s := &yamlstore.Store{}
	tree, err := s.LoadEncryptedFile(content)
	must(t, err)
	_, err = tree.Decrypt(f.DataKey(), aes.NewCipher())
	must(t, err)
	plain, err := s.EmitPlainFile(tree.Branches)
	must(t, err)
	var out map[string]any
	must(t, yaml.Unmarshal(plain, &out))
	return out
}

func wantRefusal(t *testing.T, err error, code domain.Code, at string) {
	t.Helper()
	want := string(code)
	if at != "" {
		want += ": " + at
	}
	if err == nil || err.Error() != want {
		t.Errorf("err = %v, want %s", err, want)
	}
}

var ciphertext = regexp.MustCompile(`ENC\[AES256_GCM[^\]]*\]`)

func TestGuessingThroughTheMAC(t *testing.T) {
	const value = "1234567"
	e := setup(t)
	e.put(t, teamA, "demo", map[string]string{"pin": value})
	harmless := Request{Edits: []Spec{set("demo", "pin", "other")}}

	attacks := map[string]func(file, secret, guess string) string{
		"swapped": func(file, secret, guess string) string {
			return strings.NewReplacer(secret, guess, guess, secret).Replace(file)
		},
		"guess over secret": func(file, secret, guess string) string { return strings.Replace(file, secret, guess, 1) },
		"secret over guess": func(file, secret, guess string) string { return strings.Replace(file, guess, secret, 1) },
		"secret as float": func(file, secret, _ string) string {
			return strings.Replace(file, secret, strings.Replace(secret, "type:str]", "type:float]", 1), 1)
		},
	}
	for guessName, guess := range map[string]string{"right": value, "wrong": "7654321"} {
		returned := e.create(t, alice, "list: [x, \""+guess+"\"]\n", set("demo", "pin", "list", 0))
		items := ciphertext.FindAllString(string(returned), 2)
		for name, attack := range attacks {
			forged := attack(string(returned), items[0], items[1])
			if forged == string(returned) {
				t.Fatalf("%s: the attack changed nothing", name)
			}
			out, _, err := e.svc.Edit(ctx, alice, harmless, []byte(forged))
			if out != nil || err == nil || err.Error() != "file_changed" {
				t.Errorf("guess %s, %s: err = %v, want file_changed", guessName, name, err)
			}
		}
		if _, _, err := e.svc.Edit(ctx, alice, harmless, returned); err != nil {
			t.Errorf("guess %s: the unchanged file: %v", guessName, err)
		}
	}

	f, err := sopsfile.Skeleton([]byte("a: text\n"))
	must(t, err)
	unseen, err := f.Seal(e.keys[teamA], time.Now())
	must(t, err)
	if _, _, err := e.svc.Edit(ctx, alice, harmless, unseen.Content); err != nil {
		t.Errorf("a file never seen before: %v", err)
	}
}

func TestFileOfAnotherTenant(t *testing.T) {
	e := setup(t)
	e.put(t, teamB, "demo", map[string]string{"color": "of-b"})
	file := e.create(t, alice, "a: text\n", remove("a"))
	out, _, err := e.svc.Edit(ctx, bob, Request{Edits: []Spec{set("demo", "color", "a")}}, file)
	wantRefusal(t, err, domain.CodeRecipientsRefused, "")
	if out != nil {
		t.Error("a refused call returned a file")
	}
}

func TestSecretOfAnotherTenant(t *testing.T) {
	e := setup(t)
	e.put(t, teamA, "demo", map[string]string{"color": "of-a"})
	r := Request{Create: true, Edits: []Spec{remove("a"), set("demo", "color", "data", "color")}}
	out, used, err := e.svc.Edit(ctx, bob, r, []byte("a: text\n"))
	wantRefusal(t, err, domain.CodeNotFound, "edits[1]")
	if out != nil {
		t.Error("a refused call returned a file")
	}
	entry := e.last(t)
	paths := []string{`["a"]`, `["data","color"]`}
	if entry.By != "bob" || entry.Tenant != teamB || entry.Err == nil ||
		!slices.Equal(entry.Used.Secrets, []string{"demo"}) || !slices.Equal(entry.Used.Paths, paths) ||
		!slices.Equal(used.Paths, paths) {
		t.Errorf("audit of a failed call = %+v", entry)
	}
}

func TestFileIsReturnedOnlyAfterItIsRegistered(t *testing.T) {
	e := setup(t)
	db, err := sql.Open("sqlite", "file:"+e.db)
	must(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.Exec("CREATE TRIGGER no_register BEFORE INSERT ON written_files BEGIN SELECT RAISE(ABORT, 'no'); END")
	must(t, err)

	out, _, err := e.svc.Edit(ctx, alice, Request{Create: true, Edits: []Spec{remove("a")}}, []byte("a: text\n"))
	if out != nil || domain.CodeOf(err) != domain.CodeInternal {
		t.Errorf("out = %q, err = %v, want no file and internal", out, err)
	}
}

func TestPattern(t *testing.T) {
	const password = "p{password}w\n{user}: \"x"
	e := setup(t)
	e.put(t, teamA, "demo", map[string]string{"user": "app", "password": password})
	pattern := func(p string, encode bool, path ...any) Spec {
		return Spec{Op: "set", Path: path, Secret: "demo", Pattern: p, Base64: encode}
	}
	const url = "db://{user}:{password}@db.example.test/{ user }{}{{user}}"
	const want = "db://app:" + password + "@db.example.test/{ user }{}{app}"

	file := e.create(t, alice, "app: {}\n", pattern(url, false, "app", "url"), pattern(url, true, "data", "url"))
	got := e.decrypt(t, alice, file)
	if v := got["app"].(map[string]any)["url"]; v != want {
		t.Errorf("url = %q", v)
	}
	if v := got["data"].(map[string]any)["url"]; v != base64.StdEncoding.EncodeToString([]byte(want)) {
		t.Errorf("base64 url = %q", v)
	}
	if used := e.last(t).Used.Secrets; !slices.Equal(used, []string{"demo@1"}) {
		t.Errorf("secrets used = %v", used)
	}

	for p, code := range map[string]domain.Code{
		"no key { user }":                    domain.CodeInvalidInput,
		"{user}{nope}":                       domain.CodeNotFound,
		"{user}" + strings.Repeat("x", 4096): domain.CodeInvalidInput,
	} {
		_, _, err := e.svc.Edit(ctx, alice, Request{Create: true, Edits: []Spec{pattern(p, false, "a")}}, []byte("a: \"\"\n"))
		wantRefusal(t, err, code, "edits[0]")
	}
}
