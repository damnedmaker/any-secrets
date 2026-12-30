package migrations_test

import (
	"context"
	"database/sql"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/damnedmaker/any-secrets/internal/migrations"
)

func embedded(t *testing.T, driver migrations.Driver) fs.FS {
	t.Helper()
	sub, err := fs.Sub(migrations.Files, string(driver))
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

// hasDown reports whether a migration has a statement in its Down section.
func hasDown(body string) bool {
	_, down, _ := strings.Cut(body, "-- +goose Down")
	for _, line := range strings.Split(down, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "--") {
			return true
		}
	}
	return false
}

func TestEveryNewMigrationHasDown(t *testing.T) {
	for _, driver := range []migrations.Driver{migrations.SQLite, migrations.Postgres} {
		fsys := embedded(t, driver)
		names, err := fs.Glob(fsys, "*.sql")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			v, err := migrations.Version(name)
			if err != nil {
				t.Fatal(err)
			}
			body, err := fs.ReadFile(fsys, name)
			if err != nil {
				t.Fatal(err)
			}
			if v > migrations.Floor && !hasDown(string(body)) {
				t.Errorf("%s/%s: no Down section", driver, name)
			}
		}
	}
	// The check itself must be able to fail.
	for _, body := range []string{"-- +goose Up\nSELECT 1;\n", "-- +goose Up\nSELECT 1;\n-- +goose Down\n-- nothing\n"} {
		if hasDown(body) {
			t.Errorf("hasDown(%q) = true", body)
		}
	}
}

// withFixture is the embedded migrations plus a last one with a Down, so there
// is something to revert whatever the newest real migration is.
func withFixture(t *testing.T, driver migrations.Driver) fs.FS {
	t.Helper()
	out := fstest.MapFS{"99999_fixture.sql": {Data: []byte(
		"-- +goose Up\nALTER TABLE secrets ADD COLUMN fixture TEXT NOT NULL DEFAULT '';\n" +
			"-- +goose Down\nALTER TABLE secrets DROP COLUMN fixture;\n")}}
	sub := embedded(t, driver)
	names, err := fs.Glob(sub, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		body, err := fs.ReadFile(sub, name)
		if err != nil {
			t.Fatal(err)
		}
		out[name] = &fstest.MapFile{Data: body}
	}
	return out
}

func TestUpDownUpKeepsRows(t *testing.T) {
	const stored = "placeholder-ciphertext"
	eachDriver(t, func(t *testing.T, db *sql.DB, driver migrations.Driver) {
		ctx := context.Background()
		fsys := withFixture(t, driver)
		if v, err := migrations.UpFS(ctx, db, driver, fsys); err != nil || v != 99999 {
			t.Fatalf("up = %d (%v)", v, err)
		}
		for _, q := range []string{
			`INSERT INTO secrets (id, tenant_id, name, description, origin, version, author) VALUES ('i', 'team-a', 'n', 'd', 'generated', 1, 'u')`,
			`INSERT INTO secret_values (secret_id, key_name, version, charset, ciphertext) VALUES ('i', 'k', 1, 'c', '` + stored + `')`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		refused := func(name string, fsys fs.FS, target int64) {
			t.Helper()
			_, err := migrations.DownFS(ctx, db, driver, fsys, target)
			if err == nil {
				t.Errorf("%s must be refused", name)
			} else if strings.Contains(err.Error(), stored) {
				t.Errorf("%s: the error holds a stored value", name)
			}
		}
		refused("a target below the floor", fsys, migrations.Floor-1)
		refused("a target above the newest migration", embedded(t, driver), 99999)
		refused("a database newer than the binary", embedded(t, driver), migrations.Floor)
		if v, err := migrations.DownFS(ctx, db, driver, fsys, migrations.Floor); err != nil || v != migrations.Floor {
			t.Fatalf("down = %d (%v)", v, err)
		}
		refused("a target above the database", fsys, 99999)
		if _, err := db.Exec("SELECT fixture FROM secrets"); err == nil {
			t.Error("column of the reverted migration is still there")
		}
		if v, err := migrations.UpFS(ctx, db, driver, fsys); err != nil || v != 99999 {
			t.Fatalf("up again = %d (%v)", v, err)
		}
		var value, fixture string
		err := db.QueryRow("SELECT v.ciphertext, s.fixture FROM secret_values v JOIN secrets s ON s.id = v.secret_id").Scan(&value, &fixture)
		if err != nil || value != stored || fixture != "" {
			t.Errorf("rows after up, down, up: %q %q (%v)", value, fixture, err)
		}
	})
}

func TestFailedPostgresDownHidesRowValues(t *testing.T) {
	const value = "placeholder-row-value"
	ctx := context.Background()
	db := openPostgres(t)
	fsys := fstest.MapFS{
		"00001_init.sql": {Data: []byte("-- +goose Up\nCREATE TABLE t (col TEXT);\n")},
		"00002_fixture.sql": {Data: []byte("-- +goose Up\nSELECT 1;\n" +
			"-- +goose Down\nALTER TABLE t ALTER COLUMN col TYPE integer USING col::integer;\n")},
	}
	if _, err := migrations.UpFS(ctx, db, migrations.Postgres, fsys); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO t (col) VALUES ('" + value + "')"); err != nil {
		t.Fatal(err)
	}
	_, err := migrations.DownFS(ctx, db, migrations.Postgres, fsys, migrations.Floor)
	if err == nil || strings.Contains(err.Error(), value) || !strings.Contains(err.Error(), "SQLSTATE 22P02") {
		t.Errorf("down error = %v", err)
	}
}
