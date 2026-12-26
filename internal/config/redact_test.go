package config_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/szymonrychu/any-secrets/internal/config"
)

func TestRedactedMasksSecrets(t *testing.T) {
	cfg := config.Default()
	cfg.Database.Driver = "postgres"
	cfg.Database.URL = "postgres://user:dbpass@db.example.com/vault?sslmode=hunter3"

	out := cfg.Redacted().String()
	for _, leaked := range []string{"dbpass", "hunter3"} {
		if strings.Contains(out, leaked) {
			t.Errorf("redacted output leaks %q:\n%s", leaked, out)
		}
	}
	if want := "postgres://***@db.example.com/***?***"; !strings.Contains(out, want) {
		t.Errorf("redacted output missing %q:\n%s", want, out)
	}
	if !strings.Contains(cfg.Database.URL, "dbpass") {
		t.Error("Redacted must not mutate the original")
	}
}

func TestRedactURLKeepsOnlySchemeAndHost(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"unparseable", "postgres://u:p@%zz/db", "***"},
		{"userinfo with password", "postgres://u:pw@h.example.com/db", "postgres://***@h.example.com/***"},
		{"query masked", "postgres://h.example.com/db?sslmode=require&a=b", "postgres://h.example.com/***?***"},
		{"fragment masked", "https://h.example.com/x#tok3n", "https://h.example.com/***#***"},
		{"root path kept", "https://h.example.com/", "https://h.example.com/"},
		{"keyword dsn", "host=h.example.com user=u password=hunter2 dbname=d", "***"},
		{"scheme-relative", "//u:SECRET@h/db?x=y", "***"},
		{"opaque file url", "file:/x/a.db?_key=SECRET", "***"},
		{"surrounding whitespace trimmed", "  https://h.example.com/  ", "https://h.example.com/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Database.URL = tc.in
			out := cfg.Redacted().String()
			if strings.Contains(out, "SECRET") || strings.Contains(out, "hunter2") {
				t.Errorf("leaks a secret:\n%s", out)
			}
			if !strings.Contains(out, "url: "+tc.want+"\n") && !strings.Contains(out, "url: '"+tc.want+"'") && !strings.Contains(out, "url: \""+tc.want+"\"") {
				t.Errorf("want url %q in:\n%s", tc.want, out)
			}
		})
	}
}

// FuzzRedactURL plants a token anywhere in a URL-like string; unless the token
// lands in the scheme or host, the redacted output must never contain it.
func FuzzRedactURL(f *testing.F) {
	for _, s := range []string{
		"postgres://u:", "postgres://h/", "file:/x/a.db?_key=", "password='", "//u:",
		"https:h:", "?password=", "u@h/", "postgres:/u:", "host=h password=", " //u:",
	} {
		f.Add(s, "@h/db?x=y#z")
		f.Add(s, "")
	}
	const token = "SECRETTOKEN"
	f.Fuzz(func(t *testing.T, pre, post string) {
		in := pre + token + post
		if u, err := url.Parse(strings.TrimSpace(in)); err == nil &&
			strings.Contains(strings.ToLower(u.Scheme+u.Host), strings.ToLower(token)) {
			t.Skip()
		}
		cfg := config.Default()
		cfg.Database.URL = in
		if out := cfg.Redacted().String(); strings.Contains(out, token) {
			t.Fatalf("input %q leaks the token:\n%s", in, out)
		}
	})
}
