package auth_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/damnedmaker/any-secrets/internal/auth"
	"github.com/damnedmaker/any-secrets/internal/auth/authtest"
	"github.com/damnedmaker/any-secrets/internal/config"
	"github.com/damnedmaker/any-secrets/internal/domain"
)

// oneTenant admits the group "users", which the tokens of users carry.
var (
	oneTenant = config.Tenancy{Tenants: []config.Tenant{{Name: "team-a", Groups: []string{"users"}}}}
	users     = map[string]any{"groups": "users"}
)

func newVerifier(t *testing.T, iss *authtest.Issuer, c config.Claims, ten config.Tenancy, opts ...auth.Option) *auth.Verifier {
	t.Helper()
	v, err := auth.New(context.Background(), config.Auth{OIDC: config.OIDC{Issuer: iss.URL, Audience: authtest.Audience}, Claims: c}, ten, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func authenticate(v *auth.Verifier, header, tenant string) (domain.Principal, error) {
	r, _ := http.NewRequest("GET", "http://example.com/", nil)
	if header != "" {
		r.Header.Set("Authorization", header)
	}
	if tenant != "" {
		r.Header.Set(domain.TenantHeader, tenant)
	}
	return v.Authenticate(r)
}

// unsigned builds a compact JWT with header alg and, for HS256, an HMAC keyed
// with key; for "none" the signature is empty.
func unsigned(t *testing.T, alg string, key []byte, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	in := enc(map[string]string{"alg": alg, "kid": "k1"}) + "." + enc(claims)
	if alg == "none" {
		return in + "."
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(in))
	return in + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func TestValidTokenMapsSubjectAndGroups(t *testing.T) {
	iss := authtest.New(t)
	v := newVerifier(t, iss, config.Claims{Groups: "realm_access.roles"}, oneTenant)
	tok := iss.Token(t, map[string]any{"realm_access": map[string]any{"roles": []any{"users", "readers", ""}}})
	for _, scheme := range []string{"Bearer ", "bearer "} {
		p, err := authenticate(v, scheme+tok, "")
		if err != nil {
			t.Fatal(err)
		}
		if p.Subject != "alice" || p.TenantID != "team-a" || !slices.Equal(p.Groups, []string{"users", "readers"}) {
			t.Fatalf("principal = %+v", p)
		}
	}
}

func TestRejectsExpiredWrongAudienceWrongIssuer(t *testing.T) {
	iss, other := authtest.New(t), authtest.New(t)
	v := newVerifier(t, iss, config.Claims{}, oneTenant)
	now := time.Now()
	full := map[string]any{"iss": iss.URL, "aud": authtest.Audience, "sub": "alice", "exp": now.Add(time.Hour).Unix()}
	for _, tc := range []struct {
		name, header, reason string
	}{
		{"no token", "", "missing token"},
		{"basic auth", "Basic YTpi", "missing token"},
		{"not a jwt", "Bearer abc", "malformed token"},
		{"claims not json", "Bearer " + iss.Sign("not json"), "malformed token"},
		{"expired beyond skew", "Bearer " + iss.Token(t, map[string]any{"exp": now.Add(-time.Minute).Unix()}), "expired"},
		{"no exp", "Bearer " + iss.Token(t, map[string]any{"exp": nil}), "expired"},
		{"not yet valid", "Bearer " + iss.Token(t, map[string]any{"nbf": now.Add(time.Hour).Unix()}), "not yet valid"},
		{"wrong audience", "Bearer " + iss.Token(t, map[string]any{"aud": "someone-else"}), "bad audience"},
		{"wrong issuer", "Bearer " + iss.Token(t, map[string]any{"iss": "https://other.example.test"}), "bad issuer"},
		{"foreign signing key", "Bearer " + other.Token(t, map[string]any{"iss": iss.URL}), "bad signature"},
		{"alg none", "Bearer " + unsigned(t, "none", nil, full), "unsupported algorithm"},
		{"alg HS256", "Bearer " + unsigned(t, "HS256", []byte("k1"), full), "unsupported algorithm"},
		{"no sub", "Bearer " + iss.Token(t, map[string]any{"sub": nil}), "missing subject"},
		{"ID token typ", "Bearer " + iss.Token(t, map[string]any{"typ": "ID"}), "not an access token"},
		{"no typ", "Bearer " + iss.Token(t, map[string]any{"typ": nil}), "not an access token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := authenticate(v, tc.header, "")
			var ue *domain.Unauthenticated
			if !errors.As(err, &ue) || ue.Reason != tc.reason {
				t.Fatalf("err = %v, want unauthenticated %q", err, tc.reason)
			}
			for _, leak := range []string{"someone-else", "other.example.test", "alice", iss.URL} {
				if strings.Contains(err.Error(), leak) {
					t.Fatalf("err %q carries the token or claim value %q", err, leak)
				}
			}
		})
	}
}

func TestTenantSelection(t *testing.T) {
	iss := authtest.New(t)
	v := newVerifier(t, iss, config.Claims{Groups: "groups"}, config.Tenancy{Tenants: []config.Tenant{
		{Name: "team-a", Groups: []string{"a-users", "a-admins"}},
		{Name: "team-b", Groups: []string{"b-users"}},
	}})
	for _, tc := range []struct {
		name   string
		groups []any
		header string
		tenant domain.TenantID // empty: forbidden
	}{
		{name: "one grant", groups: []any{"a-users"}, tenant: "team-a"},
		{name: "several with header", groups: []any{"a-admins", "b-users"}, header: "team-b", tenant: "team-b"},
		{name: "several without header", groups: []any{"a-admins", "b-users"}},
		{name: "header not granted", groups: []any{"a-users"}, header: "team-b"},
		{name: "no grant", groups: []any{"others"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := authenticate(v, "Bearer "+iss.Token(t, map[string]any{"groups": tc.groups}), tc.header)
			if tc.tenant == "" {
				if domain.CodeOf(err) != domain.CodeForbidden {
					t.Fatalf("err = %v, want forbidden", err)
				}
			} else if err != nil || p.TenantID != tc.tenant {
				t.Fatalf("principal = %+v, %v; want tenant %q", p, err, tc.tenant)
			}
		})
	}
}

func TestTokenTypeCheckNoneStillVerifiesTheRest(t *testing.T) {
	iss, other := authtest.New(t), authtest.New(t)
	a := config.Auth{OIDC: config.OIDC{Issuer: iss.URL, Audience: authtest.Audience, TokenTypeCheck: config.TokenTypeNone}, Claims: config.Claims{Groups: "groups"}}
	v, err := auth.New(context.Background(), a, oneTenant)
	if err != nil {
		t.Fatal(err)
	}
	token := func(i *authtest.Issuer, claim string, value any) string {
		return "Bearer " + i.Token(t, map[string]any{"groups": "users", claim: value})
	}
	for _, typ := range []any{nil, "Bearer"} {
		if _, err := authenticate(v, token(iss, "typ", typ), ""); err != nil {
			t.Fatalf("typ %v: %v", typ, err)
		}
	}
	for _, tc := range []struct {
		header, reason string
	}{
		{token(iss, "typ", "ID"), "not an access token"},
		{token(iss, "typ", "Logout"), "not an access token"},
		{token(iss, "typ", "Refresh"), "not an access token"},
		{token(iss, "typ", ""), "not an access token"},
		{token(iss, "typ", 1), "not an access token"},
		{token(iss, "aud", "someone-else"), "bad audience"},
		{token(iss, "iss", "https://other.example.test"), "bad issuer"},
		{token(other, "iss", iss.URL), "bad signature"},
		{token(iss, "exp", time.Now().Add(-time.Minute).Unix()), "expired"},
	} {
		var ue *domain.Unauthenticated
		if _, err := authenticate(v, tc.header, ""); !errors.As(err, &ue) || ue.Reason != tc.reason {
			t.Errorf("err = %v, want unauthenticated %q", err, tc.reason)
		}
	}
}

// clock is a settable test clock.
type clock struct{ t atomic.Int64 }

func (c *clock) now() time.Time { return time.Unix(0, c.t.Load()) }

// countKeys counts the requests that are not discovery (the JWKS fetches) and
// fails them while fail is set (a 503 or, with netErr, a network error).
type countKeys struct {
	n      atomic.Int32
	fail   atomic.Bool
	netErr bool
}

func (c *countKeys) RoundTrip(r *http.Request) (*http.Response, error) {
	if strings.HasSuffix(r.URL.Path, "/.well-known/openid-configuration") {
		return http.DefaultTransport.RoundTrip(r)
	}
	c.n.Add(1)
	switch {
	case !c.fail.Load():
		return http.DefaultTransport.RoundTrip(r)
	case c.netErr:
		return nil, errors.New("connection refused")
	default:
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Status: "503 Service Unavailable",
			Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	}
}

// floored builds a verifier for iss on a test clock with a counting key
// transport, and a call that authenticates one token.
func floored(t *testing.T, iss *authtest.Issuer, keys *countKeys) (*clock, func(string) error) {
	t.Helper()
	c := &clock{}
	c.t.Store(time.Now().UnixNano())
	v := newVerifier(t, iss, config.Claims{Groups: "groups"}, oneTenant, auth.WithClock(c.now), auth.WithTransport(keys))
	return c, func(tok string) error {
		_, err := authenticate(v, "Bearer "+tok, "")
		return err
	}
}

// eventually retries f for up to 2s until it returns nil. go-oidc clears its
// in-flight key fetch only after waking the waiters, so a call right after a
// fetch can briefly share the finished fetch instead of starting one.
func eventually(f func() error) (err error) {
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if err = f(); err == nil || time.Now().After(deadline) {
			return err
		}
	}
}

func unauthenticated(err error) bool {
	var u *domain.Unauthenticated
	return errors.As(err, &u)
}

func TestJWKSRefetchFloor(t *testing.T) {
	t.Run("rotation picked up once the floor passes", func(t *testing.T) {
		iss, keys := authtest.New(t), &countKeys{}
		c, call := floored(t, iss, keys)
		if err := call(iss.Token(t, users)); err != nil {
			t.Fatal(err)
		}
		iss.Rotate(t)
		rotated := iss.Token(t, users)
		if err := call(rotated); !unauthenticated(err) {
			t.Fatalf("new kid within the floor: err = %v, want unauthenticated", err)
		}
		c.t.Add(int64(auth.KeyRefetchFloor))
		if err := eventually(func() error { return call(rotated) }); err != nil {
			t.Fatalf("new kid once the floor passed: %v", err)
		}
		if n := keys.n.Load(); n != 2 {
			t.Fatalf("key set fetched %d times, want 2", n)
		}
	})
	t.Run("forged signatures refetch once per floor", func(t *testing.T) {
		iss, other, keys := authtest.New(t), authtest.New(t), &countKeys{}
		_, call := floored(t, iss, keys)
		if err := call(iss.Token(t, users)); err != nil {
			t.Fatal(err)
		}
		forged := other.Token(t, map[string]any{"iss": iss.URL, "groups": "users"})
		for range 5 {
			if err := call(forged); !unauthenticated(err) {
				t.Fatalf("forged token: err = %v, want unauthenticated", err)
			}
		}
		if n := keys.n.Load(); n != 1 {
			t.Fatalf("key set fetched %d times within the floor, want 1", n)
		}
	})
	for name, netErr := range map[string]bool{"5xx": false, "network error": true} {
		t.Run("failed fetch floored on "+name, func(t *testing.T) {
			iss, keys := authtest.New(t), &countKeys{netErr: netErr}
			keys.fail.Store(true)
			c, call := floored(t, iss, keys)
			for range 5 {
				if err := call(iss.Token(t, users)); !unauthenticated(err) {
					t.Fatalf("issuer down: err = %v, want unauthenticated", err)
				}
			}
			if n := keys.n.Load(); n != 1 {
				t.Fatalf("down issuer asked %d times within the floor, want 1", n)
			}
			keys.fail.Store(false)
			c.t.Add(int64(auth.KeyRefetchFloor))
			if err := eventually(func() error { return call(iss.Token(t, users)) }); err != nil {
				t.Fatalf("issuer back after the floor: %v", err)
			}
		})
	}
}

func TestAgentIsNamedByItsClient(t *testing.T) {
	iss := authtest.New(t)
	v := newVerifier(t, iss, config.Claims{Groups: "groups"}, oneTenant)
	p, err := authenticate(v, "Bearer "+iss.Token(t, map[string]any{"azp": "agents-demo", "groups": "users"}), "")
	if err != nil || p.By() != "agents-demo" {
		t.Fatalf("By() = %q, %v; want %q", p.By(), err, "agents-demo")
	}
}
