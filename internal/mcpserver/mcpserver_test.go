package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/szymonrychu/any-secrets/internal/api"
	"github.com/szymonrychu/any-secrets/internal/config"
	"github.com/szymonrychu/any-secrets/internal/crypt"
	"github.com/szymonrychu/any-secrets/internal/domain"
	"github.com/szymonrychu/any-secrets/internal/fileedit"
	"github.com/szymonrychu/any-secrets/internal/store"
	"github.com/szymonrychu/any-secrets/internal/vault"
)

// call runs one tool and returns the answer and the audit entries.
func call(t *testing.T, o Options, tool, arguments string) (string, []fileedit.Entry) {
	t.Helper()
	var entries []fileedit.Entry
	o.Audit = func(e fileedit.Entry) { entries = append(entries, e) }
	o.Principal = func(context.Context) (domain.Principal, bool) {
		return domain.Principal{Subject: "s", TenantID: "team-a"}, true
	}
	s := httptest.NewServer(Handler(o))
	defer s.Close()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + tool + `","arguments":` + arguments + `}}`
	r, err := http.NewRequest(http.MethodPost, s.URL, bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	answer, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(answer), entries
}

func list(entry string, n int) string {
	return "[" + strings.TrimSuffix(strings.Repeat(entry+",", n), ",") + "]"
}

// A list over its limit is refused with the code its limit has, and audited.
func TestOversizedListIsRefused(t *testing.T) {
	keys := make([]string, maxKeys+1)
	for i := range keys {
		keys[i] = `"k` + strings.Repeat("x", i) + `":{}`
	}
	for name, c := range map[string]struct{ tool, arguments, want string }{
		"edits": {"file_edit", `{"edits":` + list("{}", maxEdits+1) + `}`, "invalid_input: edits"},
		"path":  {"file_edit", `{"edits":[{"op":"remove","path":["a"]},{"op":"remove","path":` + list("0", maxParts+1) + `}]}`, "bad_path: edits[1]"},
		"keys":  {"secret_regenerate", `{"name":"a","keys":` + list(`"k"`, maxKeys+1) + `}`, "invalid_input: keys"},
		"map":   {"secret_generate", `{"name":"a","keys":{` + strings.Join(keys, ",") + `}}`, "invalid_input: keys"},
	} {
		t.Run(name, func(t *testing.T) {
			// No vault and no files: nothing may be reached.
			answer, entries := call(t, Options{}, c.tool, c.arguments)
			if !strings.Contains(answer, `"text":"`+c.want+`"`) {
				t.Errorf("answer %s, want %s", answer, c.want)
			}
			if len(entries) != 1 || entries[0].Err.Error() != c.want {
				t.Errorf("audit %+v", entries)
			}
		})
	}
}

// The text of an internal error stays in the server.
func TestInternalErrorIsOnlyInternal(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, config.Database{Driver: "sqlite", URL: "file:" + filepath.Join(t.TempDir(), "a.db")})
	if err != nil {
		t.Fatal(err)
	}
	m, err := crypt.ParseMaster([]byte(base64.StdEncoding.EncodeToString(make([]byte, 32))))
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.Open(ctx, st, m, []domain.TenantID{"team-a"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	answer, entries := call(t, Options{Vault: v}, "secret_search", `{}`)
	if !strings.Contains(answer, `"text":"internal"`) || strings.Contains(answer, "database") {
		t.Errorf("answer %s", answer)
	}
	if len(entries) != 1 || domain.CodeOf(entries[0].Err) != domain.CodeInternal {
		t.Errorf("audit %+v", entries)
	}
}

// Clients that do not read their answers hold every place only until the write
// timeout of the server.
func TestUnreadAnswersFreeTheirPlaces(t *testing.T) {
	s := api.New(api.Options{MCP: Handler(Options{}), WriteTimeout: 2 * time.Second,
		Auth: func(*http.Request) (domain.Principal, error) { return domain.Principal{Subject: "s"}, nil }})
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

	// The answer to an unknown tool quotes its name, so it is as large as the
	// request: more than the socket buffers take.
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + strings.Repeat("a", maxBody-200) + `"}}`
	request := "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n" +
		"Accept: application/json, text/event-stream\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	stuck := make([]net.Conn, maxAtOnce)
	for i := range stuck {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		if err := c.(*net.TCPConn).SetReadBuffer(4096); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(c, request); err != nil {
			t.Fatal(err)
		}
		stuck[i] = c
	}
	// The first byte of each answer shows that all places are taken.
	for _, c := range stuck {
		if _, err := c.Read(make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(500 * time.Millisecond)

	next, err := http.NewRequest(http.MethodPost, "http://"+ln.Addr().String()+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if err != nil {
		t.Fatal(err)
	}
	next.Header.Set("Content-Type", "application/json")
	next.Header.Set("Accept", "application/json, text/event-stream")
	started := time.Now()
	res, err := (&http.Client{Timeout: 4 * time.Second}).Do(next)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("status %d", res.StatusCode)
	}
	if waited := time.Since(started); waited < 500*time.Millisecond {
		t.Errorf("answered after %s: the places were not all held", waited)
	}
}
