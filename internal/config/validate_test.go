package config_test

import (
	"errors"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/plugin"

	"github.com/szymonrychu/any-secrets/internal/config"
)

func TestValidateRejects(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{"unknown driver", "database: {driver: mysql}", "database.driver"},
		{"no database url", "database: {url: ''}", "database.url"},
		{"bad log level", "log: {level: loud}", "log.level"},
		{"no issuer", "auth: {oidc: {issuer: ''}}", "auth.oidc.issuer"},
		{"http issuer", "auth: {oidc: {issuer: 'http://idp.example.com'}}", "auth.oidc.issuer"},
		{"unknown token type check", "auth: {oidc: {issuer: 'https://idp.example.com', token_type_check: any}}", "auth.oidc.token_type_check"},
		{"no tenant", "tenancy: {tenants: []}", "tenancy.tenants"},
		{"bad tenant name", "tenancy: {tenants: [{name: Team, groups: [g]}]}", "tenancy.tenants[0].name"},
		{"duplicate tenant", "tenancy: {tenants: [{name: a, groups: [g]}, {name: a, groups: [h]}]}", "duplicated"},
		{"tenant without groups", "tenancy: {tenants: [{name: a}]}", "tenancy.tenants[0].groups"},
		{"tenant with an empty group", "tenancy: {tenants: [{name: a, groups: ['']}]}", "tenancy.tenants[0].groups"},
		{"dict polled too often", "dict: {every: 0s}", "dict.every"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The case replaces one top-level block of the valid base.
			_, _, err := config.Load(config.Options{Path: writeYAML(t, override(t, tt.yaml))})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("want error containing %q, got %v", tt.want, err)
			}
			if !errors.Is(err, config.ErrInvalid) {
				t.Errorf("want ErrInvalid: %v", err)
			}
		})
	}
}

// override replaces the top-level block of base that yaml starts with.
func override(t *testing.T, yaml string) string {
	t.Helper()
	key, _, _ := strings.Cut(yaml, ":")
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(base), "\n") {
		if !strings.HasPrefix(line, key+":") {
			out = append(out, line)
		}
	}
	return strings.Join(append(out, yaml), "\n") + "\n"
}

func TestValidateAcceptsLoopbackIssuer(t *testing.T) {
	path := writeYAML(t, override(t, `auth: {oidc: {issuer: "http://localhost:9000"}}`))
	if _, _, err := config.Load(config.Options{Path: path}); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestValidateReportsEveryProblem(t *testing.T) {
	_, _, err := config.Load(config.Options{Path: writeYAML(t, "log: {level: loud}\ndatabase: {driver: mysql}\n")})
	if err == nil || !strings.Contains(err.Error(), "log.level") || !strings.Contains(err.Error(), "database.driver") {
		t.Errorf("want both problems, got %v", err)
	}
}

func ageRecipient(t *testing.T) string {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient().String()
}

func TestValidateServe(t *testing.T) {
	ok := func() config.Config {
		c := config.Default()
		c.Auth.OIDC = config.OIDC{Issuer: "https://idp.example.com", Audience: "any-secrets"}
		c.Server.PublicURL = "https://secrets.example.test"
		c.Server.LinksURL = "https://links.example.test"
		c.SOPS.PGPPublicKeys = []string{"armored key, parsed where it is used"}
		c.Tenancy.Tenants = []config.Tenant{
			{Name: "team-a", Groups: []string{"a"}, AgeRecipient: ageRecipient(t)},
			{Name: "team-b", Groups: []string{"b"}, AgeRecipient: ageRecipient(t)},
		}
		return c
	}
	tests := []struct {
		name   string
		mutate func(*config.Config)
		want   string
	}{
		{"no audience", func(c *config.Config) { c.Auth.OIDC.Audience = "" }, "auth.oidc.audience"},
		{"http public url", func(c *config.Config) { c.Server.PublicURL = "http://secrets.example.test" }, "server.public_url"},
		{"no links url", func(c *config.Config) { c.Server.LinksURL = "" }, "server.links_url"},
		{"same age recipient twice", func(c *config.Config) { c.Tenancy.Tenants[1].AgeRecipient = c.Tenancy.Tenants[0].AgeRecipient }, "tenancy.tenants[1].age_recipient"},
		{"age plugin recipient", func(c *config.Config) {
			c.Tenancy.Tenants[0].AgeRecipient = plugin.EncodeRecipient("name", []byte("data"))
		}, "tenancy.tenants[0].age_recipient"},
		{"no PGP key", func(c *config.Config) { c.SOPS.PGPPublicKeys = nil }, "sops.pgp_public_keys"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := ok()
			tt.mutate(&c)
			err := c.ValidateServe()
			if err == nil || !strings.Contains(err.Error(), tt.want) || !errors.Is(err, config.ErrInvalid) {
				t.Fatalf("want %q, got %v", tt.want, err)
			}
		})
	}
	if err := ok().ValidateServe(); err != nil {
		t.Errorf("complete serve config rejected: %v", err)
	}
}
