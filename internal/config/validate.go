package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"time"

	"filippo.io/age"

	"github.com/szymonrychu/any-secrets/internal/domain"
)

// problems collects validation messages.
type problems []error

func (p *problems) add(format string, a ...any) { *p = append(*p, fmt.Errorf(format, a...)) }

func (p problems) err() error {
	if len(p) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %w", ErrInvalid, errors.Join(p...))
}

func (p *problems) oneOf(path, val string, allowed ...string) {
	if !slices.Contains(allowed, val) {
		p.add("%s: %q is not one of %v", path, val, allowed)
	}
}

// Validate checks the configuration and reports every problem at once.
func (c Config) Validate() error {
	var p problems
	p.oneOf("database.driver", c.Database.Driver, "sqlite", "postgres")
	if c.Database.URL == "" {
		p.add("database.url: required")
	}
	p.oneOf("log.level", c.Log.Level, "debug", "info", "warn", "error")
	p.oneOf("log.format", c.Log.Format, "text", "json")
	p.oneOf("auth.oidc.token_type_check", c.Auth.OIDC.TokenTypeCheck, TokenTypeBearer, TokenTypeNone)
	iss := c.Auth.OIDC.Issuer
	if u, err := url.Parse(iss); err != nil || u.Host == "" || u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname())) {
		p.add("auth.oidc.issuer: %q must be an https URL (http only on a loopback host)", iss)
	}
	if c.Dict.Every < time.Second {
		p.add("dict.every: %s is below the least, 1s", c.Dict.Every)
	}
	if len(c.Tenancy.Tenants) == 0 {
		p.add("tenancy.tenants: at least one tenant required")
	}
	seen := map[string]bool{}
	for i, t := range c.Tenancy.Tenants {
		path := fmt.Sprintf("tenancy.tenants[%d]", i)
		switch {
		case !domain.ValidTenant(t.Name):
			p.add("%s.name: %q must match %s", path, t.Name, domain.TenantName)
		case seen[t.Name]:
			p.add("%s.name: %q is duplicated", path, t.Name)
		}
		seen[t.Name] = true
		if len(t.Groups) == 0 || slices.Contains(t.Groups, "") {
			p.add("%s.groups: at least one group required, none empty", path)
		}
	}
	return p.err()
}

// loopback reports whether host is localhost or a loopback IP.
func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ValidateServe checks what only a serving process needs, on top of Validate.
// A refused recipient is not echoed: it may be a private key put in the wrong place.
func (c Config) ValidateServe() error {
	var p problems
	if c.Auth.OIDC.Audience == "" {
		p.add("auth.oidc.audience: required to serve")
	}
	for _, s := range []struct{ path, url string }{{"server.public_url", c.Server.PublicURL}, {"server.links_url", c.Server.LinksURL}} {
		if u, err := url.Parse(s.url); err != nil || u.Scheme != "https" || u.Host == "" {
			p.add("%s: required to serve, an https URL", s.path)
		}
	}
	seen := map[string]bool{}
	for i, t := range c.Tenancy.Tenants {
		r, err := age.ParseX25519Recipient(t.AgeRecipient)
		switch {
		case err != nil:
			p.add("tenancy.tenants[%d].age_recipient: must be a native X25519 age recipient", i)
		case seen[r.String()]:
			p.add("tenancy.tenants[%d].age_recipient: is the recipient of another tenant", i)
		default:
			seen[r.String()] = true
		}
	}
	if len(c.SOPS.PGPPublicKeys) == 0 || slices.Contains(c.SOPS.PGPPublicKeys, "") {
		p.add("sops.pgp_public_keys: at least one key required to serve, none empty")
	}
	return p.err()
}
