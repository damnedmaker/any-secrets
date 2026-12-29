// Package auth is the OIDC resource server: it verifies bearer tokens against
// the configured issuer and maps their claims to a domain.Principal.
package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"

	"github.com/szymonrychu/any-secrets/internal/config"
	"github.com/szymonrychu/any-secrets/internal/domain"
)

// ClockSkew is how far exp may lie in the past and nbf in the future for a
// token to still be accepted.
const ClockSkew = 30 * time.Second

// HTTPTimeout bounds every request to the issuer (discovery and key fetches).
const HTTPTimeout = 10 * time.Second

// KeyRefetchFloor is the least time between two key set fetches: go-oidc
// refetches on every unknown kid or bad signature, so without a floor each
// forged token would cost a request to the issuer.
const KeyRefetchFloor = 30 * time.Second

// SigningAlgs is the algorithm allowlist: asymmetric only, so "none" and
// HS* (an HMAC keyed with the public key) never verify.
var SigningAlgs = []string{
	oidc.RS256, oidc.RS384, oidc.RS512,
	oidc.ES256, oidc.ES384, oidc.ES512,
	oidc.PS256, oidc.PS384, oidc.PS512, oidc.EdDSA,
}

// joseAlgs is SigningAlgs for go-jose, built once.
var joseAlgs = func() []jose.SignatureAlgorithm {
	out := make([]jose.SignatureAlgorithm, len(SigningAlgs))
	for i, a := range SigningAlgs {
		out[i] = jose.SignatureAlgorithm(a)
	}
	return out
}()

// plainNameRe is a plain name, the only text of a claim that may name a caller
// in records: 1 to 64 ASCII letters, digits and . _ @ + -, so no spaces, control
// or invisible characters and no look-alike letters.
var plainNameRe = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,64}$`)

// Verifier authenticates requests by their bearer token.
type Verifier struct {
	v         *oidc.IDTokenVerifier
	issuer    string
	audience  string
	typeCheck string
	groupsAt  string
	tenants   []config.Tenant
	now       func() time.Time
}

type options struct {
	now       func() time.Time
	transport http.RoundTripper
}

// Option tunes New.
type Option func(*options)

// WithClock replaces time.Now for token times and the key refetch floor.
func WithClock(now func() time.Time) Option { return func(o *options) { o.now = now } }

// WithTransport replaces http.DefaultTransport for requests to the issuer.
func WithTransport(rt http.RoundTripper) Option { return func(o *options) { o.transport = rt } }

// New discovers the issuer of a (its discovery document must name the same
// issuer) and builds a verifier that requires a.OIDC.Audience in aud.
// Every request to the issuer is bounded by HTTPTimeout; ctx bounds discovery.
func New(ctx context.Context, a config.Auth, t config.Tenancy, opts ...Option) (*Verifier, error) {
	o := options{now: time.Now, transport: http.DefaultTransport}
	for _, opt := range opts {
		opt(&o)
	}
	floor := &keysFloor{next: o.transport, now: o.now}
	ctx = oidc.ClientContext(ctx, &http.Client{Timeout: HTTPTimeout, Transport: floor})
	p, err := oidc.NewProvider(ctx, a.OIDC.Issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	var d struct {
		JWKS string `json:"jwks_uri"`
	}
	if err := p.Claims(&d); err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	floor.url = d.JWKS
	// The key set keeps ctx for its background fetches, client included.
	v := p.VerifierContext(ctx, &oidc.Config{
		ClientID:             a.OIDC.Audience,
		SupportedSigningAlgs: SigningAlgs,
		SkipExpiryCheck:      true, // exp and nbf are checked with a symmetric ClockSkew
	})
	return &Verifier{v: v, issuer: a.OIDC.Issuer, audience: a.OIDC.Audience, typeCheck: a.OIDC.TokenTypeCheck,
		groupsAt: a.Claims.Groups, tenants: slices.Clone(t.Tenants), now: o.now}, nil
}

func unauthenticated(reason string) error { return &domain.Unauthenticated{Reason: reason} }

// Authenticate is an api.Authenticator: a missing or invalid token is a
// *domain.Unauthenticated naming the reason category, a tenant that cannot be
// selected a forbidden refusal, returned with the principal (no TenantID) so it
// can be logged. No error carries token or claim values.
func (v *Verifier) Authenticate(r *http.Request) (domain.Principal, error) {
	scheme, raw, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || raw == "" {
		return domain.Principal{}, unauthenticated("missing token")
	}
	jws, err := jose.ParseSignedCompact(raw, joseAlgs)
	if err != nil {
		var alg *jose.ErrUnexpectedSignatureAlgorithm
		if errors.As(err, &alg) {
			return domain.Principal{}, unauthenticated("unsupported algorithm")
		}
		return domain.Principal{}, unauthenticated("malformed token")
	}
	// The claims are read once from this parse; they are trusted only after
	// Verify succeeds, which checks the signature over these same bytes.
	var claims map[string]any
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &claims); err != nil || claims == nil {
		return domain.Principal{}, unauthenticated("malformed token")
	}
	tok, err := v.v.Verify(r.Context(), raw)
	if err != nil {
		return domain.Principal{}, unauthenticated(v.reason(claims, err))
	}
	now := v.now()
	if tok.Expiry.IsZero() || now.After(tok.Expiry.Add(ClockSkew)) {
		return domain.Principal{}, unauthenticated("expired")
	}
	if nbf, ok := claims["nbf"].(float64); ok && time.Unix(int64(nbf), 0).After(now.Add(ClockSkew)) {
		return domain.Principal{}, unauthenticated("not yet valid")
	}
	if tok.Subject == "" {
		return domain.Principal{}, unauthenticated("missing subject")
	}
	// Keycloak types an access token "Bearer"; ID, Refresh, Logout and Offline tokens are other things.
	// Only the explicit opt-out lets a token without typ through, so an unset value keeps the check.
	if typ, has := claims["typ"]; typ != "Bearer" && (has || v.typeCheck != config.TokenTypeNone) {
		return domain.Principal{}, unauthenticated("not an access token")
	}
	p := domain.Principal{Subject: tok.Subject, Name: name(claims, tok.Subject), Groups: v.groups(claims)}
	var err2 error
	p.TenantID, err2 = v.tenant(p.Groups, r.Header.Get(domain.TenantHeader))
	if err2 != nil {
		return p, err2
	}
	return p, nil
}

// name is preferred_username when it is a plain name, else the client the token
// was issued to (azp; agents' logins carry no preferred_username), else subject.
func name(claims map[string]any, subject string) string {
	for _, c := range []string{"preferred_username", "azp"} {
		if n, ok := claims[c].(string); ok && plainNameRe.MatchString(n) {
			return n
		}
	}
	return subject
}

// tenant is the tenant of one request: the granted one selected names (the
// domain.TenantHeader value), else the only tenant groups grant. Anything else
// is forbidden.
func (v *Verifier) tenant(groups []string, selected string) (domain.TenantID, error) {
	var granted []string
	for _, t := range v.tenants {
		if slices.ContainsFunc(t.Groups, func(g string) bool { return slices.Contains(groups, g) }) {
			granted = append(granted, t.Name)
		}
	}
	switch {
	case selected != "" && slices.Contains(granted, selected):
		return domain.TenantID(selected), nil
	case selected == "" && len(granted) == 1:
		return domain.TenantID(granted[0]), nil
	}
	return "", domain.Refuse(domain.CodeForbidden)
}

// reason names why Verify rejected a token with these (unverified) claims.
// go-oidc has no typed errors for issuer, audience or signature failures (it
// wraps them with %v; its one typed error, TokenExpiredError, cannot occur
// with SkipExpiryCheck), so issuer and audience are compared here, and only
// the signature falls back to go-oidc's message prefix. Tests pin every
// category on a real token, so a go-oidc wording change fails them.
func (v *Verifier) reason(claims map[string]any, err error) string {
	switch {
	case claims["iss"] != v.issuer:
		return "bad issuer"
	case !hasAudience(claims["aud"], v.audience):
		return "bad audience"
	case strings.HasPrefix(err.Error(), "failed to verify signature"):
		return "bad signature"
	default:
		return "invalid token"
	}
}

// hasAudience reports whether the aud claim (a string or a list) names want.
func hasAudience(aud any, want string) bool {
	if s, ok := aud.(string); ok {
		return s == want
	}
	list, _ := aud.([]any)
	return slices.Contains(list, any(want))
}

// groups reads the groups claim (a list of strings or one string) and drops
// empty names.
func (v *Verifier) groups(claims map[string]any) []string {
	var names []string
	switch g := lookup(claims, v.groupsAt).(type) {
	case string:
		names = []string{g}
	case []any:
		for _, x := range g {
			if s, ok := x.(string); ok {
				names = append(names, s)
			}
		}
	}
	return slices.DeleteFunc(names, func(n string) bool { return n == "" })
}

// lookup returns the claim named path, else follows path as dot-separated
// object keys (realm_access.roles); nil when absent.
func lookup(claims map[string]any, path string) any {
	if path == "" {
		return nil
	}
	if v, ok := claims[path]; ok {
		return v
	}
	var cur any = claims
	for seg := range strings.SplitSeq(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[seg]
	}
	return cur
}

// errKeysFloored is the answer to a key set request within KeyRefetchFloor of
// a failed fetch, when no earlier fetch succeeded.
var errKeysFloored = errors.New("key set fetch failed less than KeyRefetchFloor ago")

// keysFloor answers requests for the key set url from memory while the last
// fetch, successful or not, is younger than KeyRefetchFloor: the last good key
// set if there is one, else errKeysFloored. Other requests pass.
type keysFloor struct {
	next http.RoundTripper
	now  func() time.Time
	url  string

	mu   sync.Mutex
	at   time.Time // last fetch attempt; zero before the first
	resp []byte    // last good key set
	hdr  http.Header
}

func (f *keysFloor) RoundTrip(r *http.Request) (*http.Response, error) {
	if f.url == "" || r.URL.String() != f.url {
		return f.next.RoundTrip(r)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.at.IsZero() || f.now().Sub(f.at) >= KeyRefetchFloor {
		f.at = f.now()
		resp, err := f.next.RoundTrip(r)
		if err != nil || resp.StatusCode != http.StatusOK {
			return resp, err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		f.resp, f.hdr = body, resp.Header
	}
	if f.resp == nil {
		return nil, errKeysFloored
	}
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: f.hdr.Clone(),
		Body: io.NopCloser(bytes.NewReader(f.resp)), ContentLength: int64(len(f.resp)), Request: r}, nil
}
