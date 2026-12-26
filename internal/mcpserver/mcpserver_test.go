package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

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
