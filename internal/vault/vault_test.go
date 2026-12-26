package vault_test

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/szymonrychu/any-secrets/internal/config"
	"github.com/szymonrychu/any-secrets/internal/crypt"
	"github.com/szymonrychu/any-secrets/internal/domain"
	"github.com/szymonrychu/any-secrets/internal/store"
	"github.com/szymonrychu/any-secrets/internal/vault"
)

const (
	teamA domain.TenantID = "team-a"
	teamB domain.TenantID = "team-b"
	teamC domain.TenantID = "team-c"
)

var (
	ctx   = context.Background()
	alice = domain.Principal{Subject: "sub-a", Name: "alice", TenantID: teamA}
	bob   = domain.Principal{Subject: "sub-b", Name: "bob", TenantID: teamB}
)

type env struct {
	path  string
	store *store.Store
	vault *vault.Vault
}

func master(t *testing.T, fill string) *crypt.Master {
	t.Helper()
	m, err := crypt.ParseMaster([]byte(base64.StdEncoding.EncodeToString([]byte(strings.Repeat(fill, 32)))))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func setup(t *testing.T) env {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a.db")
	s, err := store.Open(ctx, config.Database{Driver: "sqlite", URL: "file:" + path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	v, err := vault.Open(ctx, s, master(t, "m"), []domain.TenantID{teamA, teamB})
	if err != nil {
		t.Fatal(err)
	}
	return env{path: path, store: s, vault: v}
}

func generate(t *testing.T, v *vault.Vault, p domain.Principal, name, description string, keys map[string]vault.KeySpec) vault.Info {
	t.Helper()
	info, err := v.Generate(ctx, p, name, description, keys)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func resolve(t *testing.T, v *vault.Vault, tenant domain.TenantID, name string) vault.Resolved {
	t.Helper()
	r, err := v.Resolve(ctx, tenant, name)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func names(t *testing.T, v *vault.Vault, p domain.Principal, query string) []string {
	t.Helper()
	found, err := v.Search(ctx, p, query)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range found {
		out = append(out, i.Name)
	}
	return out
}

func wantCode(t *testing.T, err error, code domain.Code) {
	t.Helper()
	if domain.CodeOf(err) != code {
		t.Errorf("err = %v, want %s", err, code)
	}
}

func TestGenerateSearchDelete(t *testing.T) {
	e := setup(t)
	info := generate(t, e.vault, alice, "demo-database", "Login of the Demo app", map[string]vault.KeySpec{
		"password": {},
		"token":    {Length: 128, Charset: "hex"},
		"salt":     {Length: 16, Charset: "base64"},
	})
	if info.Version != 1 || info.Origin != "generated" || info.UpdatedAt.IsZero() ||
		!slices.Equal(info.Keys, []string{"password", "salt", "token"}) {
		t.Errorf("info = %+v", info)
	}
	got := resolve(t, e.vault, teamA, "demo-database")
	for key, pattern := range map[string]string{
		"password": `^[A-Za-z0-9]{32}$`,
		"token":    `^[0-9a-f]{128}$`,
		"salt":     `^[A-Za-z0-9+/]{16}$`,
	} {
		if !regexp.MustCompile(pattern).MatchString(got.Values[key]) {
			t.Errorf("value of %s does not match %s", key, pattern)
		}
	}
	generate(t, e.vault, alice, "another", "mail relay", map[string]vault.KeySpec{"password": {}})

	for query, want := range map[string][]string{
		"":        {"another", "demo-database"},
		"DATAB":   {"demo-database"},
		"demo a":  {"demo-database"},
		"Relay":   {"another"},
		"nothing": nil,
	} {
		if got := names(t, e.vault, alice, query); !slices.Equal(got, want) {
			t.Errorf("Search(%q) = %v, want %v", query, got, want)
		}
	}

	_, err := e.vault.Generate(ctx, alice, "another", "", map[string]vault.KeySpec{"password": {}})
	wantCode(t, err, domain.CodeNameTaken)
	for _, spec := range []vault.KeySpec{{Length: 15}, {Length: 129}, {Charset: "ascii"}} {
		_, err = e.vault.Generate(ctx, alice, "bad", "", map[string]vault.KeySpec{"password": spec})
		wantCode(t, err, domain.CodeInvalidInput)
	}

	gone, err := e.vault.Delete(ctx, alice, "demo-database")
	if err != nil || gone.Name != "demo-database" || len(gone.Keys) != 3 {
		t.Errorf("Delete = %+v, %v", gone, err)
	}
	if got := names(t, e.vault, alice, ""); !slices.Equal(got, []string{"another"}) {
		t.Errorf("after delete: %v", got)
	}
	_, err = e.vault.Resolve(ctx, teamA, "demo-database")
	wantCode(t, err, domain.CodeNotFound)
}

func TestRegenerateChangesOnlyTheNamedKeys(t *testing.T) {
	e := setup(t)
	generate(t, e.vault, alice, "demo-database", "", map[string]vault.KeySpec{
		"password": {Length: 40, Charset: "hex"},
		"username": {},
	})
	before := resolve(t, e.vault, teamA, "demo-database")

	info, err := e.vault.Regenerate(ctx, alice, "demo-database", []string{"password"})
	if err != nil || info.Version != 2 {
		t.Fatalf("Regenerate = %+v, %v", info, err)
	}
	after := resolve(t, e.vault, teamA, "demo-database")
	if after.Version != 2 || after.Values["username"] != before.Values["username"] {
		t.Error("the other key changed")
	}
	if after.Values["password"] == before.Values["password"] || !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(after.Values["password"]) {
		t.Error("password was not made anew with its length and charset")
	}
	if got := versions(t, e); !maps.Equal(got, map[string]int{"password": 2, "username": 1}) {
		t.Errorf("value versions = %v", got)
	}

	_, err = e.vault.Regenerate(ctx, alice, "demo-database", []string{"username", "missing"})
	wantCode(t, err, domain.CodeNotFound)
	_, err = e.vault.Regenerate(ctx, alice, "demo-database", nil)
	wantCode(t, err, domain.CodeInvalidInput)
	if got := resolve(t, e.vault, teamA, "demo-database"); !maps.Equal(got.Values, after.Values) || got.Version != 2 {
		t.Error("a refused regenerate changed the secret")
	}
	if err := e.vault.Check(ctx, teamA, "demo-database", []string{"password", "username"}); err != nil {
		t.Errorf("Check = %v", err)
	}
	wantCode(t, e.vault.Check(ctx, teamA, "demo-database", []string{"missing"}), domain.CodeNotFound)

	if err := e.store.Tx(ctx, func(tx *store.Tx) error {
		return tx.InsertSecret(ctx, teamA, store.Secret{ID: "id-helm", Name: "from-helm", Origin: store.OriginHelm, Version: 1, Author: "helm"})
	}); err != nil {
		t.Fatal(err)
	}
	_, err = e.vault.Regenerate(ctx, alice, "from-helm", []string{"password"})
	wantCode(t, err, domain.CodeHelmOwned)
	_, err = e.vault.Delete(ctx, alice, "from-helm")
	wantCode(t, err, domain.CodeHelmOwned)
}

// versions is the stored version of every value of team-a's only secret.
func versions(t *testing.T, e env) map[string]int {
	t.Helper()
	out := map[string]int{}
	if err := e.store.Read(ctx, func(tx *store.Tx) error {
		s, err := tx.Secret(ctx, teamA, "demo-database")
		if err != nil {
			return err
		}
		values, err := tx.Values(ctx, teamA, s.ID)
		for _, v := range values {
			out[v.Key] = v.Version
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTenantsDoNotSeeEachOther(t *testing.T) {
	e := setup(t)
	generate(t, e.vault, alice, "demo-database", "demo", map[string]vault.KeySpec{"password": {}})
	before := resolve(t, e.vault, teamA, "demo-database")

	if got := names(t, e.vault, bob, ""); len(got) != 0 {
		t.Errorf("Search = %v", got)
	}
	_, err := e.vault.Regenerate(ctx, bob, "demo-database", []string{"password"})
	wantCode(t, err, domain.CodeNotFound)
	_, err = e.vault.Delete(ctx, bob, "demo-database")
	wantCode(t, err, domain.CodeNotFound)
	_, err = e.vault.Resolve(ctx, teamB, "demo-database")
	wantCode(t, err, domain.CodeNotFound)
	wantCode(t, e.vault.Check(ctx, teamB, "demo-database", nil), domain.CodeNotFound)

	// The same name is free in the other tenant.
	generate(t, e.vault, bob, "demo-database", "", map[string]vault.KeySpec{"password": {}})
	if got := resolve(t, e.vault, teamA, "demo-database"); !maps.Equal(got.Values, before.Values) {
		t.Error("team-b changed the secret of team-a")
	}
}

func TestWrongMasterKeyStopsTheStart(t *testing.T) {
	e := setup(t)
	rows := func() (out []store.TenantKeyRow) {
		if err := e.store.Read(ctx, func(tx *store.Tx) (err error) {
			out, err = tx.TenantKeys(ctx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := rows()

	// A tenant new to the config, and one that left it.
	for _, tenants := range [][]domain.TenantID{{teamA, teamB, teamC}, {teamC}} {
		_, err := vault.Open(ctx, e.store, master(t, "x"), tenants)
		if err == nil || err.Error() != "the master key does not fit this database" {
			t.Errorf("Open = %v", err)
		}
	}
	after := rows()
	if !slices.EqualFunc(before, after, func(a, b store.TenantKeyRow) bool {
		return a.Tenant == b.Tenant && a.MasterKeyID == b.MasterKeyID && slices.Equal(a.Wrapped, b.Wrapped)
	}) {
		t.Errorf("tenant keys changed: %d rows, then %d", len(before), len(after))
	}

	v, err := vault.Open(ctx, e.store, master(t, "m"), []domain.TenantID{teamC})
	if err != nil || v.TenantKey(teamC) == nil || len(rows()) != 3 {
		t.Errorf("Open with the right key = %v, %d rows", err, len(rows()))
	}
}

func TestMovedRowIsRefused(t *testing.T) {
	e := setup(t)
	two := map[string]vault.KeySpec{"password": {}, "username": {}}
	generate(t, e.vault, alice, "demo-database", "", two)
	generate(t, e.vault, alice, "another", "", two)
	generate(t, e.vault, bob, "demo-database", "", two)

	db, err := sql.Open("sqlite", "file:"+e.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	const id = "(SELECT id FROM secrets WHERE tenant_id = ? AND name = ?)"
	// move copies the ciphertext of a value of team-a's demo-database over
	// another one and expects the resolve of the target to fail.
	move := func(tenant domain.TenantID, name, key string) {
		t.Helper()
		var original []byte
		if err := db.QueryRow("SELECT ciphertext FROM secret_values WHERE key_name = ? AND secret_id = "+id,
			key, tenant, name).Scan(&original); err != nil {
			t.Fatal(err)
		}
		put := func(cipher string, args ...any) {
			t.Helper()
			if _, err := db.Exec("UPDATE secret_values SET ciphertext = "+cipher+" WHERE key_name = ? AND secret_id = "+id,
				append(args, key, tenant, name)...); err != nil {
				t.Fatal(err)
			}
		}
		put("(SELECT ciphertext FROM secret_values WHERE key_name = 'password' AND secret_id = "+id+")", teamA, "demo-database")
		_, err := e.vault.Resolve(ctx, tenant, name)
		if err == nil {
			t.Errorf("a value moved to %s/%s/%s resolves", tenant, name, key)
		}
		wantCode(t, err, domain.CodeInternal)
		put("?", original)
		resolve(t, e.vault, tenant, name)
	}
	move(teamA, "demo-database", "username")
	move(teamA, "another", "password")
	move(teamB, "demo-database", "password")
}

// The generated secrets of a tenant are bounded; those of the dict do not count.
func TestGeneratedSecretsAreBounded(t *testing.T) {
	e := setup(t)
	err := e.store.Tx(ctx, func(tx *store.Tx) error {
		for i := range 499 {
			for _, origin := range []store.Origin{store.OriginGenerated, store.OriginHelm} {
				name := fmt.Sprintf("%s-%d", origin, i)
				if err := tx.InsertSecret(ctx, teamA, store.Secret{ID: name, Name: name, Origin: origin, Version: 1, Author: "test"}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]vault.KeySpec{"code": {}}
	generate(t, e.vault, alice, "the-500th", "", keys)
	if _, err := e.vault.Generate(ctx, alice, "one-more", "", keys); err == nil || err.Error() != "too_large: name" {
		t.Errorf("err = %v, want too_large: name", err)
	}
	generate(t, e.vault, bob, "one-more", "", keys)
}
