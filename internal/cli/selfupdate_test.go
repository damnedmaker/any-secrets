package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/damnedmaker/any-secrets/internal/selfupdate"
)

// ChildEnv makes the test binary play the new release that self-update runs (see TestMain).
const ChildEnv = "SELF_UPDATE_TEST_CHILD"

// validConfig is a configuration without a database URL.
const validConfig = "auth: {oidc: {issuer: 'https://id.example.com'}}\ntenancy: {tenants: [{name: team-a, groups: [a]}]}\n"

type fakeUpdater struct {
	res    selfupdate.Result
	err    error
	notice bool // whether Notice was called with the notice enabled
}

func (f *fakeUpdater) Run(context.Context, selfupdate.Options, io.Writer) (selfupdate.Result, error) {
	return f.res, f.err
}

func (f *fakeUpdater) Notice(_ context.Context, _ string, enabled func() bool, _ io.Writer) {
	f.notice = enabled()
}

// runWith runs the command line with home as the home and working directory.
func runWith(t *testing.T, home string, u updater, args ...string) (string, error) {
	t.Helper()
	for _, name := range []string{"HOME", "XDG_CACHE_HOME"} {
		t.Setenv(name, home)
	}
	t.Chdir(home)
	cmd := newRootCmd(u)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestSelfUpdateMigrates(t *testing.T) {
	t.Setenv("ANY_SECRETS_CONFIG", "")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	upgraded := selfupdate.Result{Version: "9.9.9", Path: self, Upgraded: true}
	const failed = "updated to 9.9.9, but the database was not migrated"
	for name, tc := range map[string]struct {
		yaml     string
		args     []string // after self-update; CFG stands for the config file
		noConfig bool
		res      selfupdate.Result
		child    string
		out      string // expected arguments of the new program, "" when nothing may run
		err      string
	}{
		"database":             {res: upgraded, out: "--config=CFG migrate"},
		"no database":          {res: upgraded, args: []string{"--database-url", "file:absent.db"}},
		"no configuration":     {res: upgraded, noConfig: true},
		"database URL only":    {res: upgraded, noConfig: true, args: []string{"--database-url", "file:any-secrets.db"}, err: failed},
		"postgres URL, sqlite": {res: upgraded, args: []string{"--database-url", "postgres://u:placeholder-password@db.example.test/x"}},
		"unreadable database":  {res: upgraded, args: []string{"--database-url", "file:any-secrets.db/placeholder-password"}, err: failed},
		"downgrade":            {res: selfupdate.Result{Version: "0.0.1", Path: self}},
		"nothing replaced":     {},
		"migrate fails":        {res: upgraded, child: "fail", err: failed},
		"config does not load": {res: upgraded, yaml: "nonsense: 1\n", err: failed},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			cfg, db := filepath.Join(home, "cfg.yaml"), filepath.Join(home, "any-secrets.db")
			for file, text := range map[string]string{
				cfg: validConfig + "database: {url: 'file:" + db + "'}\n" + tc.yaml,
				db:  "",
			} {
				if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv(ChildEnv, "ok")
			if tc.child != "" {
				t.Setenv(ChildEnv, tc.child)
			}
			args := []string{"self-update"}
			if !tc.noConfig {
				args = append(args, "--config", cfg)
			}
			out, err := runWith(t, home, &fakeUpdater{res: tc.res}, append(args, tc.args...)...)
			want := ""
			if tc.out != "" {
				want = "child [" + strings.ReplaceAll(tc.out, "CFG", cfg) + "]\n"
			}
			if out != want {
				t.Errorf("output %q, want %q", out, want)
			}
			if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
				t.Errorf("error %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "placeholder-password") {
				t.Errorf("error shows the database URL: %v", err)
			}
			if entries, _ := os.ReadDir(home); len(entries) != 2 {
				t.Errorf("files created: %v", entries)
			}
		})
	}
}

func TestSelfUpdateWrongFlagsAreUsageErrors(t *testing.T) {
	_, err := runWith(t, t.TempDir(), &fakeUpdater{err: fmt.Errorf("%w: x", selfupdate.ErrUsage)}, "self-update")
	if ExitCode(err) != ExitUsage {
		t.Errorf("error %v", err)
	}
}

func TestUpdateNotice(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "cfg.yaml")
	if err := os.WriteFile(cfg, []byte(validConfig+"database: {url: 'file:absent.db'}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ANY_SECRETS_CONFIG", cfg)
	for args, want := range map[string]bool{
		"version": true, "config validate": true,
		"self-update": false, "completion bash": false, "__complete ver": false,
	} {
		u := &fakeUpdater{}
		if _, err := runWith(t, t.TempDir(), u, strings.Fields(args)...); err != nil || u.notice != want {
			t.Errorf("%s: notice %v (error %v), want %v", args, u.notice, err, want)
		}
	}
	t.Setenv("ANY_SECRETS_UPDATE__NOTICE", "false")
	u := &fakeUpdater{}
	if _, err := runWith(t, t.TempDir(), u, "version"); err != nil || u.notice {
		t.Errorf("turned off: notice %v (error %v)", u.notice, err)
	}
	// A bare release binary, with no config file at all, is told too.
	t.Setenv("ANY_SECRETS_CONFIG", "")
	t.Setenv("ANY_SECRETS_UPDATE__NOTICE", "")
	u = &fakeUpdater{}
	if _, err := runWith(t, t.TempDir(), u, "version"); err != nil || !u.notice {
		t.Errorf("no config file: notice %v (error %v)", u.notice, err)
	}
}
