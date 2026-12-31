package store_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/damnedmaker/any-secrets/internal/config"
	"github.com/damnedmaker/any-secrets/internal/domain"
	"github.com/damnedmaker/any-secrets/internal/store"
)

const (
	teamA domain.TenantID = "team-a"
	teamB domain.TenantID = "team-b"
)

var ctx = context.Background()

// eachDriver runs fn against a fresh store per driver; Postgres needs
// ANY_SECRETS_TEST_POSTGRES_URL.
func eachDriver(t *testing.T, fn func(t *testing.T, s *store.Store)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		fn(t, open(t, config.Database{Driver: "sqlite", URL: "file:" + filepath.Join(t.TempDir(), "a.db")}))
	})
	t.Run("postgres", func(t *testing.T) {
		url := os.Getenv("ANY_SECRETS_TEST_POSTGRES_URL")
		if url == "" {
			t.Skip("ANY_SECRETS_TEST_POSTGRES_URL not set; Postgres is proven in CI")
		}
		db, err := sql.Open("pgx", url)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		if _, err := db.Exec("DROP SCHEMA public CASCADE; CREATE SCHEMA public"); err != nil {
			t.Fatal(err)
		}
		fn(t, open(t, config.Database{Driver: "postgres", URL: url}))
	})
}

func open(t *testing.T, d config.Database) *store.Store {
	t.Helper()
	s, err := store.Open(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func write(t *testing.T, s *store.Store, fn func(tx *store.Tx) error) {
	t.Helper()
	if err := s.Tx(ctx, fn); err != nil {
		t.Fatal(err)
	}
}

// refused runs fn in its own transaction, which must fail with code.
func refused(t *testing.T, s *store.Store, code domain.Code, fn func(tx *store.Tx) error) {
	t.Helper()
	if err := s.Tx(ctx, fn); domain.CodeOf(err) != code {
		t.Errorf("err = %v, want %s", err, code)
	}
}

func read[T any](t *testing.T, s *store.Store, fn func(tx *store.Tx) (T, error)) T {
	t.Helper()
	var out T
	if err := s.Read(ctx, func(tx *store.Tx) (err error) {
		out, err = fn(tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

var (
	demo     = store.Secret{ID: "id-1", Name: "demo-database", Description: "demo", Origin: store.OriginGenerated, Version: 1, Author: "alice"}
	username = store.Value{Key: "username", Version: 1, Charset: "alnum", Sealed: []byte{1, 2}}
	password = store.Value{Key: "password", Version: 1, Charset: "hex", Sealed: []byte{0, 3}}
)

// seed stores demo with its two values for team-a.
func seed(t *testing.T, s *store.Store) {
	t.Helper()
	write(t, s, func(tx *store.Tx) error {
		if err := tx.InsertSecret(ctx, teamA, demo); err != nil {
			return err
		}
		if err := tx.PutValue(ctx, teamA, demo.ID, username); err != nil {
			return err
		}
		return tx.PutValue(ctx, teamA, demo.ID, password)
	})
}

func checkSecret(t *testing.T, got, want store.Secret, keys ...string) {
	t.Helper()
	if time.Since(got.UpdatedAt).Abs() > time.Minute {
		t.Errorf("updated at %v", got.UpdatedAt)
	}
	if !slices.Equal(got.Keys, keys) {
		t.Errorf("keys = %v, want %v", got.Keys, keys)
	}
	got.UpdatedAt, got.Keys = time.Time{}, nil
	want.UpdatedAt, want.Keys = time.Time{}, nil
	if got.ID != want.ID || got.Name != want.Name || got.Description != want.Description ||
		got.Origin != want.Origin || got.Version != want.Version || got.Author != want.Author {
		t.Errorf("secret = %+v, want %+v", got, want)
	}
}

func checkValues(t *testing.T, s *store.Store, want ...store.Value) {
	t.Helper()
	got := read(t, s, func(tx *store.Tx) ([]store.Value, error) { return tx.Values(ctx, teamA, demo.ID) })
	equal := slices.EqualFunc(got, want, func(a, b store.Value) bool {
		return a.Key == b.Key && a.Version == b.Version && a.Charset == b.Charset && slices.Equal(a.Sealed, b.Sealed)
	})
	if !equal {
		t.Errorf("values = %+v, want %+v", got, want)
	}
}

func TestSecretRoundTrip(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *store.Store) {
		seed(t, s)
		bare := store.Secret{ID: "id-2", Name: "another", Origin: store.OriginHelm, Version: 1, Author: "helm"}
		write(t, s, func(tx *store.Tx) error { return tx.InsertSecret(ctx, teamA, bare) })

		all := read(t, s, func(tx *store.Tx) ([]store.Secret, error) { return tx.Secrets(ctx, teamA) })
		if len(all) != 2 {
			t.Fatalf("secrets = %+v", all)
		}
		checkSecret(t, all[0], bare)
		checkSecret(t, all[1], demo, "password", "username")
		checkValues(t, s, password, username)

		next := demo
		next.Description, next.Version, next.Author = "changed", 2, "bob"
		rotated := store.Value{Key: "password", Version: 2, Charset: "base64", Sealed: []byte{9}}
		write(t, s, func(tx *store.Tx) error {
			if err := tx.UpdateSecret(ctx, teamA, next); err != nil {
				return err
			}
			if err := tx.PutValue(ctx, teamA, demo.ID, rotated); err != nil {
				return err
			}
			return tx.DeleteValue(ctx, teamA, demo.ID, "username")
		})
		got := read(t, s, func(tx *store.Tx) (store.Secret, error) { return tx.Secret(ctx, teamA, demo.Name) })
		checkSecret(t, got, next, "password")
		checkValues(t, s, rotated)

		row := store.TenantKeyRow{Tenant: teamA, MasterKeyID: "m1", Wrapped: []byte{4, 5}}
		write(t, s, func(tx *store.Tx) error {
			if err := tx.PutTenantKey(ctx, row); err != nil {
				return err
			}
			return tx.PutFile(ctx, teamA, []byte("hmac"), []byte("digest"))
		})
		rows := read(t, s, func(tx *store.Tx) ([]store.TenantKeyRow, error) { return tx.TenantKeys(ctx) })
		if len(rows) != 1 || rows[0].Tenant != teamA || rows[0].MasterKeyID != "m1" || !slices.Equal(rows[0].Wrapped, row.Wrapped) {
			t.Errorf("tenant keys = %+v", rows)
		}
		write(t, s, func(tx *store.Tx) error {
			digest, known, err := tx.FileDigest(ctx, teamA, []byte("hmac"))
			if !known || string(digest) != "digest" {
				t.Errorf("FileDigest = %q, %v", digest, known)
			}
			return err
		})
	})
}

func TestNameIsTakenPerTenant(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *store.Store) {
		seed(t, s)
		again := demo
		again.ID = "id-2"
		refused(t, s, domain.CodeNameTaken, func(tx *store.Tx) error { return tx.InsertSecret(ctx, teamA, again) })
		write(t, s, func(tx *store.Tx) error { return tx.InsertSecret(ctx, teamB, again) })
	})
}

func TestOtherTenantSeesNothing(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *store.Store) {
		seed(t, s)
		write(t, s, func(tx *store.Tx) error { return tx.PutFile(ctx, teamA, []byte("hmac"), []byte("digest")) })

		if got := read(t, s, func(tx *store.Tx) ([]store.Secret, error) { return tx.Secrets(ctx, teamB) }); len(got) != 0 {
			t.Errorf("Secrets = %+v", got)
		}
		if got := read(t, s, func(tx *store.Tx) ([]store.Value, error) { return tx.Values(ctx, teamB, demo.ID) }); len(got) != 0 {
			t.Errorf("Values = %+v", got)
		}
		refused(t, s, domain.CodeNotFound, func(tx *store.Tx) error {
			_, err := tx.Secret(ctx, teamB, demo.Name)
			return err
		})
		changed := demo
		changed.Description = "taken over"
		refused(t, s, domain.CodeNotFound, func(tx *store.Tx) error { return tx.UpdateSecret(ctx, teamB, changed) })
		refused(t, s, domain.CodeNotFound, func(tx *store.Tx) error { return tx.DeleteSecret(ctx, teamB, demo.ID) })
		evil := store.Value{Key: "password", Version: 9, Sealed: []byte{6}}
		refused(t, s, domain.CodeNotFound, func(tx *store.Tx) error { return tx.PutValue(ctx, teamB, demo.ID, evil) })
		evil.Key = "extra"
		refused(t, s, domain.CodeNotFound, func(tx *store.Tx) error { return tx.PutValue(ctx, teamB, demo.ID, evil) })
		refused(t, s, domain.CodeNotFound, func(tx *store.Tx) error { return tx.DeleteValue(ctx, teamB, demo.ID, "password") })
		// An id belongs to one secret, so it cannot be inserted a second time.
		refused(t, s, domain.CodeNameTaken, func(tx *store.Tx) error { return tx.InsertSecret(ctx, teamB, demo) })
		write(t, s, func(tx *store.Tx) error {
			digest, known, err := tx.FileDigest(ctx, teamB, []byte("hmac"))
			if known || digest != nil {
				t.Errorf("FileDigest = %q, %v", digest, known)
			}
			if err != nil {
				return err
			}
			return tx.PutFile(ctx, teamB, []byte("hmac"), []byte("other"))
		})

		got := read(t, s, func(tx *store.Tx) (store.Secret, error) { return tx.Secret(ctx, teamA, demo.Name) })
		checkSecret(t, got, demo, "password", "username")
		checkValues(t, s, password, username)
		write(t, s, func(tx *store.Tx) error {
			digest, _, err := tx.FileDigest(ctx, teamA, []byte("hmac"))
			if string(digest) != "digest" {
				t.Errorf("digest of team-a = %q", digest)
			}
			return err
		})
	})
}

func TestDeleteTakesTheValues(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *store.Store) {
		seed(t, s)
		write(t, s, func(tx *store.Tx) error { return tx.DeleteSecret(ctx, teamA, demo.ID) })
		refused(t, s, domain.CodeNotFound, func(tx *store.Tx) error {
			_, err := tx.Secret(ctx, teamA, demo.Name)
			return err
		})
		// The same id again, which the service never does, shows rows left behind.
		write(t, s, func(tx *store.Tx) error { return tx.InsertSecret(ctx, teamA, demo) })
		checkValues(t, s)
	})
}

// A secret and its values are read in two statements, which must agree.
func TestReadSeesOneMoment(t *testing.T) {
	eachDriver(t, func(t *testing.T, s *store.Store) {
		seed(t, s)
		version := func(tx *store.Tx) int {
			got, err := tx.Secret(ctx, teamA, demo.Name)
			if err != nil {
				t.Fatal(err)
			}
			return got.Version
		}
		read(t, s, func(tx *store.Tx) (struct{}, error) {
			before := version(tx)
			next := demo
			next.Version = before + 1
			write(t, s, func(w *store.Tx) error { return w.UpdateSecret(ctx, teamA, next) })
			if after := version(tx); after != before {
				t.Errorf("version within one Read = %d, then %d", before, after)
			}
			return struct{}{}, nil
		})
	})
}

// A Postgres URL under the sqlite driver holds a password, which a bad escape must not show.
func TestExistsDoesNotQuoteTheURL(t *testing.T) {
	for _, url := range []string{
		"postgres://u:placeholder%zz@db.example.test/x",
		"postgres://db.example.test/x?password=placeholder%zz",
	} {
		err := store.Exists(config.Database{Driver: "sqlite", URL: url})
		if err == nil || strings.Contains(err.Error(), "zz") {
			t.Errorf("%s: error %v", url, err)
		}
	}
}
