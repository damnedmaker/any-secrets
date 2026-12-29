package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/szymonrychu/any-secrets/internal/config"
)

// base is the smallest valid configuration.
const base = `database: {url: "file:any-secrets.db"}
auth: {oidc: {issuer: "https://idp.example.com"}}
tenancy: {tenants: [{name: team-a, groups: [g]}]}
`

func writeYAML(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "any-secrets.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEnvOverridesFileAndFlagsOverrideEnv(t *testing.T) {
	path := writeYAML(t, base+"log: {level: warn, format: json}\ndict: {every: 1m}\n")
	t.Setenv("ANY_SECRETS_LOG__LEVEL", "error")
	t.Setenv("ANY_SECRETS_LOG__FORMAT", "text")
	t.Setenv("ANY_SECRETS_DATABASE__UNSAFE_ALLOW_NEWER_SCHEMA", "true")
	t.Setenv("ANY_SECRETS_CONFIG", path)
	flags := map[string]string{"log-format": "json"}

	cfg, _, err := config.Load(config.Options{Flags: flags})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.Database.UnsafeAllowNewerSchema {
		t.Error("env bool: unsafe_allow_newer_schema not set")
	}
	if cfg.Log.Level != "error" {
		t.Errorf("env should beat file: level = %q", cfg.Log.Level)
	}
	if cfg.Log.Format != "json" {
		t.Errorf("flag should beat env: format = %q", cfg.Log.Format)
	}
	if cfg.Dict.Every != time.Minute {
		t.Errorf("file should beat defaults: dict.every = %s", cfg.Dict.Every)
	}
	if cfg.Keys.Dir != "/etc/any-secrets/keys" {
		t.Errorf("default kept: keys.dir = %q", cfg.Keys.Dir)
	}
}

func TestVariablesExpandInYAMLStringsOnly(t *testing.T) {
	t.Setenv("SECRETS_TEST_URL", "postgres://db.example.com/x")
	t.Setenv("SECRETS_TEST_EMPTY", "")
	path := writeYAML(t, `
database: {driver: postgres, url: "${SECRETS_TEST_URL}"}
auth: {oidc: {issuer: "${SECRETS_TEST_UNSET:-https://idp.example.com}", audience: "${SECRETS_TEST_EMPTY:-fallback}"}}
tenancy: {tenants: [{name: team-a, groups: [g]}]}
`)
	cfg, _, err := config.Load(config.Options{Path: path})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Database.URL != "postgres://db.example.com/x" || cfg.Auth.OIDC.Issuer != "https://idp.example.com" || cfg.Auth.OIDC.Audience != "fallback" {
		t.Errorf("expansion: %+v %+v", cfg.Database, cfg.Auth.OIDC)
	}
}

func TestUnknownKeyIsRejectedByName(t *testing.T) {
	path := writeYAML(t, base+"embedders:\n  e: {kind: openai}\nserver:\n  lisen: x\n")
	_, _, err := config.Load(config.Options{Path: path})
	if err == nil {
		t.Fatal("want an unknown key error")
	}
	for _, want := range []string{"embedders", "server.lisen", path} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q missing %q", err, want)
		}
	}
	if !errors.Is(err, config.ErrInvalid) {
		t.Errorf("unknown key must be ErrInvalid: %v", err)
	}
}

func TestUnknownEnvNameWarnsWithoutValue(t *testing.T) {
	t.Setenv("ANY_SECRETS_LOG_LEVEL", "topsecretvalue")
	t.Setenv("ANY_SECRETS_A_TYPO", "x")
	t.Setenv("ANY_SECRETS_URL_SRC", "file:src.db")
	path := writeYAML(t, strings.Replace(base, "file:any-secrets.db", "${ANY_SECRETS_URL_SRC}", 1))

	_, ignored, err := config.Load(config.Options{Path: path})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if want := []string{"ANY_SECRETS_A_TYPO", "ANY_SECRETS_LOG_LEVEL"}; !slices.Equal(ignored, want) {
		t.Errorf("ignored = %v, want %v", ignored, want)
	}
}

func TestDecodeErrorDoesNotEchoValue(t *testing.T) {
	for name, val := range map[string]string{"string for a list of tenants": "SECRET", "number for a list of tenants": "7.31x"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("ANY_SECRETS_TENANCY__TENANTS", val)
			_, _, err := config.Load(config.Options{Path: writeYAML(t, "log:\n  level: warn\n")})
			if err == nil {
				t.Fatal("want a decode error")
			}
			if strings.Contains(err.Error(), val) {
				t.Errorf("error echoes the raw value: %v", err)
			}
		})
	}
}

func TestMissingExplicitFileIsAnError(t *testing.T) {
	if _, _, err := config.Load(config.Options{Path: filepath.Join(t.TempDir(), "nope.yaml")}); err == nil {
		t.Fatal("want error for missing explicit config file")
	}
}
