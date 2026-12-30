package cli_test

import (
	"bytes"
	"database/sql"
	"log"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/damnedmaker/any-secrets/internal/cli"
)

func TestSchemaWarningUsesConfiguredLogger(t *testing.T) {
	d := deploy(t)
	t.Setenv("ANY_SECRETS_DATABASE__UNSAFE_ALLOW_NEWER_SCHEMA", "true")
	stdLog := log.Writer()
	var stderr bytes.Buffer
	migrate := func() {
		t.Helper()
		cmd := cli.NewRootCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"--config", d.config, "migrate"})
		must(t, cmd.Execute())
	}
	migrate()
	db, err := sql.Open("sqlite", d.db)
	must(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.Exec("INSERT INTO goose_db_version (version_id, is_applied) VALUES (99999, 1)")
	must(t, err)
	migrate()
	if want := `"msg":"database schema is newer than this binary knows"`; !strings.Contains(stderr.String(), want) {
		t.Errorf("stderr %q, want a JSON line with %s", stderr.String(), want)
	}
	if log.Writer() != stdLog {
		t.Error("the std log package was redirected")
	}
}
