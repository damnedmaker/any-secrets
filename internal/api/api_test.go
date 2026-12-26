package api_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/szymonrychu/any-secrets/internal/api"
	"github.com/szymonrychu/any-secrets/internal/domain"
)

func newServer(t *testing.T, o api.Options) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(api.New(o).Handler())
	t.Cleanup(ts.Close)
	return ts
}

// refusing is a server that refuses every login, with an MCP handler that must
// not be reached.
func refusing(t *testing.T) *httptest.Server {
	t.Helper()
	return newServer(t, api.Options{
		Auth: func(*http.Request) (domain.Principal, error) {
			return domain.Principal{}, &domain.Unauthenticated{Reason: "expired"}
		},
		Resource: api.NewProtectedResource("https://secrets.example.test/", "https://auth.example.test"),
		MCP:      http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("MCP reached without auth") }),
	})
}

func do(t *testing.T, method, url, body string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func TestRefusedBearerTokenGetsInvalidTokenChallenge(t *testing.T) {
	ts := refusing(t)
	for _, auth := range []string{"Bearer expired", "bearer expired", "Basic eDp5", ""} {
		req, err := http.NewRequest("GET", ts.URL+"/mcp", nil)
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		got := resp.Header.Get("WWW-Authenticate")
		want := strings.HasPrefix(strings.ToLower(auth), "bearer ")
		if resp.StatusCode != 401 || strings.Contains(got, `error="invalid_token"`) != want ||
			!strings.Contains(got, "resource_metadata=") || !strings.Contains(got, "scope=") {
			t.Errorf("%q = %d %q, invalid_token want %v", auth, resp.StatusCode, got, want)
		}
	}
}

func TestUnauthenticatedGets401WithResourceMetadataAndScope(t *testing.T) {
	ts := refusing(t)
	const want = `Bearer resource_metadata="https://secrets.example.test/.well-known/oauth-protected-resource/mcp", scope="openid profile"`
	if code, _, h := do(t, "GET", ts.URL+"/mcp", ""); code != 401 || h.Get("WWW-Authenticate") != want {
		t.Errorf("/mcp = %d %q, want 401 %q", code, h.Get("WWW-Authenticate"), want)
	}
	code, body, _ := do(t, "GET", ts.URL+"/.well-known/oauth-protected-resource", "")
	if code != 200 || !strings.Contains(body, `"authorization_servers":["https://auth.example.test"]`) ||
		!strings.Contains(body, `"scopes_supported":["openid","profile"]`) {
		t.Errorf("metadata = %d %s", code, body)
	}
}

func TestMCPHasItsOwnPathSuffixedResourceMetadata(t *testing.T) {
	code, body, _ := do(t, "GET", refusing(t).URL+"/.well-known/oauth-protected-resource/mcp", "")
	want := `{"resource":"https://secrets.example.test/mcp","authorization_servers":["https://auth.example.test"],"bearer_methods_supported":["header"],"scopes_supported":["openid","profile"]}`
	if code != 200 || strings.TrimSpace(body) != want {
		t.Errorf("mcp metadata = %d %s, want %s", code, body, want)
	}
}

func TestServeShutsDownOnCancelAndFailsReadiness(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	s := api.New(api.Options{})
	go func() { done <- s.Serve(ctx, ln) }()
	if code, _, _ := do(t, "GET", "http://"+ln.Addr().String()+"/readyz", ""); code != 200 {
		t.Fatalf("readyz = %d", code)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve = %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("readyz after shutdown = %d, want 503", w.Code)
	}
}

// A request without a login must not hold its connection for ever: its body is
// read before the refusal is sent.
func TestSlowBodyIsCutOff(t *testing.T) {
	s := api.New(api.Options{MCP: http.NotFoundHandler(), ReadTimeout: 200 * time.Millisecond,
		Auth: func(*http.Request) (domain.Principal, error) {
			return domain.Principal{}, &domain.Unauthenticated{Reason: "missing token"}
		}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := io.WriteString(c, "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\na"); err != nil {
		t.Fatal(err)
	}
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("status %d", res.StatusCode)
	}
}
