package auth_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/szymonrychu/any-secrets/internal/auth"
	"github.com/szymonrychu/any-secrets/internal/config"
	"github.com/szymonrychu/any-secrets/internal/domain"
)

// TestDexLogin signs in through a running Dex (testdata/dex.yaml, started by
// scripts/dex-test.sh), whose tokens carry no typ claim.
func TestDexLogin(t *testing.T) {
	issuer := os.Getenv("ANY_SECRETS_TEST_DEX_ISSUER")
	if issuer == "" {
		t.Skip("ANY_SECRETS_TEST_DEX_ISSUER is not set; mise run test:dex")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	token := dexAccessToken(ctx, t, issuer)

	// "authors" is the group of the user of Dex's mockCallback connector.
	tenancy := config.Tenancy{Tenants: []config.Tenant{{Name: "team-a", Groups: []string{"authors"}}}}
	for _, check := range []string{config.TokenTypeBearer, config.TokenTypeNone} {
		a := config.Auth{OIDC: config.OIDC{Issuer: issuer, Audience: "any-secrets", TokenTypeCheck: check}, Claims: config.Default().Auth.Claims}
		v, err := auth.New(ctx, a, tenancy)
		if err != nil {
			t.Fatal(err)
		}
		p, err := authenticate(v, "Bearer "+token, "")
		if check == config.TokenTypeNone {
			if err != nil || p.Subject == "" || p.TenantID != "team-a" {
				t.Fatalf("%s: principal = %+v, %v", check, p, err)
			}
			continue
		}
		var ue *domain.Unauthenticated
		if !errors.As(err, &ue) || ue.Reason != "not an access token" {
			t.Fatalf("%s: err = %v, want the token type refused", check, err)
		}
	}
}

// dexAccessToken runs the authorization code flow. The test Dex approves at
// once, so following its redirects up to the callback is the whole sign-in.
func dexAccessToken(ctx context.Context, t *testing.T, issuer string) string {
	t.Helper()
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		t.Fatal(err)
	}
	const callbackHost = "127.0.0.1:5557" // nothing listens: the redirect to it is not followed
	// Dex puts groups in a token only when the groups scope is asked for, and
	// issues a refresh token only with offline_access.
	c := oauth2.Config{ClientID: "any-secrets", Endpoint: p.Endpoint(), RedirectURL: "http://" + callbackHost + "/callback",
		Scopes: []string{oidc.ScopeOpenID, "profile", "groups", oidc.ScopeOfflineAccess}}
	c.Endpoint.AuthStyle = oauth2.AuthStyleInParams
	client := &http.Client{CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if r.URL.Host == callbackHost {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	verifier := oauth2.GenerateVerifier()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.AuthCodeURL("state", oauth2.S256ChallengeOption(verifier)), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	back, err := resp.Location()
	if err != nil {
		t.Fatalf("sign-in ended with %s and no redirect to the callback", resp.Status)
	}
	tok, err := c.Exchange(ctx, back.Query().Get("code"), oauth2.VerifierOption(verifier))
	if err != nil {
		t.Fatal(err)
	}
	if tok.RefreshToken == "" {
		t.Fatal("no refresh token")
	}
	return tok.AccessToken
}
