package cli_test

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/szymonrychu/any-secrets/internal/cli"
)

func TestMigrateDown(t *testing.T) {
	d := deploy(t)
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		cmd := cli.NewRootCmd()
		cmd.SetArgs(append(args, "--config", d.config))
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		err := cmd.Execute()
		return out.String(), err
	}
	upDown := func(t *testing.T, driver string, flags ...string) {
		t.Helper()
		if _, err := run(append([]string{"migrate"}, flags...)...); err != nil {
			t.Fatal(err)
		}
		out, err := run(append([]string{"migrate", "down", "1"}, flags...)...)
		if err != nil || out != driver+" is at version 1\n" {
			t.Fatalf("out %q err %v", out, err)
		}
	}

	path := filepath.Join(d.dir, "a.db")
	_, err := run("migrate", "down", "1")
	if _, statErr := os.Stat(path); cli.ExitCode(err) != cli.ExitRuntime || !os.IsNotExist(statErr) {
		t.Fatalf("missing database: err %v, stat %v", err, statErr)
	}
	// A Postgres URL while the driver is sqlite must not show its password.
	_, err = run("migrate", "down", "1", "--database-url", "postgres://u:placeholder-password@db.example.test/x")
	if err == nil || strings.Contains(err.Error(), "placeholder-password") {
		t.Errorf("postgres url with sqlite driver: err %v", err)
	}
	if _, err := run("migrate", "down", "x"); cli.ExitCode(err) != cli.ExitUsage {
		t.Errorf("down x: err %v", err)
	}
	t.Run("sqlite", func(t *testing.T) { upDown(t, "sqlite") })

	t.Run("postgres", func(t *testing.T) {
		url := os.Getenv("ANY_SECRETS_TEST_POSTGRES_URL")
		if url == "" {
			t.Skip("ANY_SECRETS_TEST_POSTGRES_URL not set; proven in CI")
		}
		db, err := sql.Open("pgx", url)
		must(t, err)
		defer func() { _ = db.Close() }()
		_, err = db.Exec("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
		must(t, err)
		t.Setenv("ANY_SECRETS_DATABASE__DRIVER", "postgres")
		upDown(t, "postgres", "--database-url", url)
	})
}
