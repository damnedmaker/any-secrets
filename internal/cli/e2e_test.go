package cli_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/ProtonMail/go-crypto/openpgp"
	pgparmor "github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/getsops/sops/v3/aes"
	yamlstore "github.com/getsops/sops/v3/stores/yaml"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"

	"github.com/szymonrychu/any-secrets/internal/auth/authtest"
	"github.com/szymonrychu/any-secrets/internal/cli"
	"github.com/szymonrychu/any-secrets/internal/config"
	"github.com/szymonrychu/any-secrets/internal/crypt"
	"github.com/szymonrychu/any-secrets/internal/domain"
	"github.com/szymonrychu/any-secrets/internal/store"
	"github.com/szymonrychu/any-secrets/internal/vault"
)

const (
	linksURL = "https://links.example.test"
	// marker is plain text of a skeleton that must stay out of logs and errors.
	marker = "skeleton-marker-team-a"
)

// The values of the dict, known to the test.
var dictValues = []string{"dict-code-team-a-0123456789", "relay.team-a.example.test", "dict-code-team-b-9876543210"}

const dictFile = `tenants:
  team-a:
    mail-relay:
      description: The example mail relay
      keys:
        host: relay.team-a.example.test
        code: dict-code-team-a-0123456789
  team-b:
    other-relay:
      description: Only team-b sees this
      keys:
        code: dict-code-team-b-9876543210
`

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// deployment is the files a server is started from.
type deployment struct {
	issuer     *authtest.Issuer
	dir        string
	config     string
	db         string
	identities map[string]*age.X25519Identity
}

func write(t *testing.T, path, content string) {
	t.Helper()
	must(t, os.WriteFile(path, []byte(content), 0o600))
}

func newIdentity(t *testing.T) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	must(t, err)
	return id
}

func deploy(t *testing.T) *deployment {
	t.Helper()
	d := &deployment{issuer: authtest.New(t), dir: t.TempDir(), identities: map[string]*age.X25519Identity{}}
	keys := filepath.Join(d.dir, "keys")
	must(t, os.Mkdir(keys, 0o700))
	master := make([]byte, 32)
	_, err := rand.Read(master)
	must(t, err)
	// As the key script writes them, with and without a final newline.
	write(t, filepath.Join(keys, "master.key"), base64.StdEncoding.EncodeToString(master)+"\n")
	for tenant, end := range map[string]string{"team-a": "\n", "team-b": ""} {
		d.identities[tenant] = newIdentity(t)
		write(t, filepath.Join(keys, "age-"+tenant+".key"), d.identities[tenant].String()+end)
	}

	e, err := openpgp.NewEntity("team", "", "team@example.test", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	must(t, err)
	var pgp bytes.Buffer
	w, err := pgparmor.Encode(&pgp, openpgp.PublicKeyType, nil)
	must(t, err)
	must(t, e.Serialize(w))
	must(t, w.Close())

	d.db = "file:" + filepath.Join(d.dir, "a.db")
	dict := filepath.Join(d.dir, "tenants.yaml")
	write(t, dict, dictFile)
	cfg, err := yaml.Marshal(map[string]any{
		"database": map[string]any{"driver": "sqlite", "url": d.db},
		"log":      map[string]any{"level": "debug", "format": "json"},
		"auth":     map[string]any{"oidc": map[string]any{"issuer": d.issuer.URL, "audience": authtest.Audience}},
		"server": map[string]any{"listen": "127.0.0.1:0", "public_url": "https://secrets.example.test",
			"links_listen": "127.0.0.1:0", "links_url": linksURL},
		"sops": map[string]any{"pgp_public_keys": []string{pgp.String()}},
		"tenancy": map[string]any{"tenants": []map[string]any{
			{"name": "team-a", "groups": []string{"any-secrets-team-a"}, "age_recipient": d.identities["team-a"].Recipient().String()},
			{"name": "team-b", "groups": []string{"any-secrets-team-b"}, "age_recipient": d.identities["team-b"].Recipient().String()},
		}},
		"keys": map[string]any{"dir": keys},
		"dict": map[string]any{"file": dict},
	})
	must(t, err)
	d.config = filepath.Join(d.dir, "config.yaml")
	write(t, d.config, string(cfg))
	return d
}

// logBuffer collects what serve writes to stderr.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func serveCommand(ctx context.Context, d *deployment, log io.Writer) error {
	cmd := cli.NewRootCmd()
	cmd.SetArgs([]string{"serve", "--config", d.config})
	cmd.SetOut(log)
	cmd.SetErr(log)
	return cmd.ExecuteContext(ctx)
}

var serving = regexp.MustCompile(`"msg":"serving","addr":"([^"]+)","links_addr":"([^"]+)"`)

// start runs serve until the test ends and returns the base URLs of the tools and
// of the links, and the log.
func start(t *testing.T, d *deployment) (string, string, *logBuffer) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	log := &logBuffer{}
	done := make(chan error, 1)
	go func() { done <- serveCommand(ctx, d, log) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if m := serving.FindStringSubmatch(log.String()); m != nil {
			return "http://" + m[1], "http://" + m[2], log
		}
		select {
		case err := <-done:
			done <- err
			t.Fatalf("serve ended: %v\n%s", err, log)
		default:
		}
	}
	t.Fatalf("serve did not listen:\n%s", log)
	return "", "", nil
}

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

// run is one test run over a server: it keeps everything the server answered.
type run struct {
	t    *testing.T
	d    *deployment
	base string
	// links is the base URL of the upload links.
	links string
	// said holds every answer without its file and command fields.
	said []string
	// files holds every returned file, tokens every link token.
	files, tokens []string
	// values are all secret values the test has learned.
	values map[string]bool
	calls  int
}

func (r *run) client(who, tenant string) *mcp.ClientSession {
	r.t.Helper()
	token := r.d.issuer.Token(r.t, map[string]any{"sub": "sub-" + who, "preferred_username": who, "groups": []string{"any-secrets-" + tenant}})
	s, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(context.Background(),
		&mcp.StreamableClientTransport{Endpoint: r.base + "/mcp", HTTPClient: &http.Client{Transport: bearer(token)}, DisableStandaloneSSE: true}, nil)
	must(r.t, err)
	r.t.Cleanup(func() { _ = s.Close() })
	return s
}

// call runs a tool and returns its structured answer, or the text of its error.
func (r *run) call(s *mcp.ClientSession, tool string, args map[string]any) (map[string]any, string) {
	r.t.Helper()
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	must(r.t, err)
	r.calls++
	if res.IsError {
		text := res.Content[0].(*mcp.TextContent).Text
		r.said = append(r.said, text)
		return nil, text
	}
	b, err := json.Marshal(res.StructuredContent)
	must(r.t, err)
	var out map[string]any
	must(r.t, json.Unmarshal(b, &out))
	// The text copy of the answer must say the same as the structured one.
	var text map[string]any
	must(r.t, json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &text))
	if fmt.Sprint(text) != fmt.Sprint(out) {
		r.t.Errorf("%s: the two answers differ", tool)
	}
	rest := map[string]any{}
	for k, v := range out {
		switch k {
		case "content":
			r.files = append(r.files, v.(string))
		case "command":
			r.tokens = append(r.tokens, tokenOf(r.t, v.(string)))
			// The command may name the token, never a value.
			r.files = append(r.files, v.(string))
		default:
			rest[k] = v
		}
	}
	said, err := json.Marshal(rest)
	must(r.t, err)
	r.said = append(r.said, string(said))
	return out, ""
}

func (r *run) ok(s *mcp.ClientSession, tool string, args map[string]any) map[string]any {
	r.t.Helper()
	out, refusal := r.call(s, tool, args)
	if refusal != "" {
		r.t.Fatalf("%s: %s", tool, refusal)
	}
	return out
}

func (r *run) refused(s *mcp.ClientSession, want, tool string, args map[string]any) {
	r.t.Helper()
	if _, got := r.call(s, tool, args); got != want {
		r.t.Errorf("%s: %q, want %q", tool, got, want)
	}
}

func tokenOf(t *testing.T, command string) string {
	t.Helper()
	_, rest, ok := strings.Cut(command, " "+linksURL+"/files/")
	token, _, ok2 := strings.Cut(rest, " ")
	if !ok || !ok2 {
		t.Fatalf("no link in the command %q", command)
	}
	return token
}

// upload posts content to the link of token on the running server.
func (r *run) upload(token, content string) (int, string) {
	r.t.Helper()
	res, err := http.Post(r.links+"/files/"+token, "application/yaml", strings.NewReader(content))
	must(r.t, err)
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	must(r.t, err)
	if res.StatusCode == http.StatusOK {
		r.files = append(r.files, string(body))
	} else {
		r.said = append(r.said, string(body))
	}
	r.calls++
	return res.StatusCode, string(body)
}

// decrypt opens a returned file with the tenant's key, which the test holds, and
// learns every value in it.
func (r *run) decrypt(tenant, content string) map[string]any {
	r.t.Helper()
	s := &yamlstore.Store{}
	tree, err := s.LoadEncryptedFile([]byte(content))
	must(r.t, err)
	var doc struct {
		Sops struct {
			Age []struct {
				Enc string `yaml:"enc"`
			} `yaml:"age"`
		} `yaml:"sops"`
	}
	must(r.t, yaml.Unmarshal([]byte(content), &doc))
	plainKey, err := age.Decrypt(armor.NewReader(strings.NewReader(doc.Sops.Age[0].Enc)), r.d.identities[tenant])
	must(r.t, err)
	key, err := io.ReadAll(plainKey)
	must(r.t, err)
	_, err = tree.Decrypt(key, aes.NewCipher())
	must(r.t, err)
	plain, err := s.EmitPlainFile(tree.Branches)
	must(r.t, err)
	var out map[string]any
	must(r.t, yaml.Unmarshal(plain, &out))
	return out
}

func (r *run) learn(values ...any) {
	r.t.Helper()
	for _, v := range values {
		s, ok := v.(string)
		if !ok || len(s) < 16 {
			r.t.Fatalf("not a value: %v", v)
		}
		r.values[s] = true
	}
}

func set(secret, key string, path ...any) map[string]any {
	return map[string]any{"op": "set", "path": path, "secret": secret, "key": key}
}

func edits(e ...map[string]any) []map[string]any { return e }

func TestNothingShowsAValue(t *testing.T) {
	d := deploy(t)
	base, links, log := start(t, d)
	r := &run{t: t, d: d, base: base, links: links, values: map[string]bool{}}
	for _, v := range dictValues {
		r.values[v] = true
	}
	alice, bob := r.client("alice", "team-a"), r.client("bob", "team-b")

	found := r.ok(alice, "secret_search", map[string]any{"query": ""})
	if list := found["secrets"].([]any); len(list) != 1 || list[0].(map[string]any)["name"] != "mail-relay" {
		t.Errorf("search of team-a: %v", found)
	}
	made := r.ok(alice, "secret_generate", map[string]any{"name": "demo-database", "description": "Login of the demo app",
		"keys": map[string]any{"code": map[string]any{"length": 40}, "seed": map[string]any{"charset": "hex"}}})
	if made["origin"] != "generated" || made["version"] != 1.0 || made["note"] != nil {
		t.Errorf("generate: %v", made)
	}
	r.refused(alice, "name_taken", "secret_generate", map[string]any{"name": "demo-database", "keys": map[string]any{"code": map[string]any{}}})
	r.refused(alice, "invalid_input: arguments", "secret_generate", map[string]any{"name": "typed", "value": "typed-by-an-agent"})
	r.refused(alice, "helm_owned", "secret_delete", map[string]any{"name": "mail-relay"})

	// A new file: every kind of edit.
	skeleton := "app:\n    note: " + marker + "\n    list: [x]\nempty: {} # this one is lost\n"
	all := edits(
		set("demo-database", "code", "data", "code"),
		set("demo-database", "seed", "app", "list", 0),
		set("mail-relay", "code", "relay", "code"),
		map[string]any{"op": "set", "path": []any{"relay", "url"}, "secret": "mail-relay", "pattern": "smtp://{code}@{host}/", "base64": false},
		map[string]any{"op": "set", "path": []any{"data", "0"}, "secret": "mail-relay", "key": "code", "base64": true},
	)
	created := r.ok(alice, "file_edit", map[string]any{"content": skeleton, "create": true, "edits": all})
	if created["note"] != "1 comments of the file could not be kept." {
		t.Errorf("note = %v", created["note"])
	}
	file := created["content"].(string)
	plain := r.decrypt("team-a", file)
	data, app := plain["data"].(map[string]any), plain["app"].(map[string]any)
	r.learn(data["code"], app["list"].([]any)[0])
	if got := data["0"]; got != base64.StdEncoding.EncodeToString([]byte(dictValues[0])) {
		t.Errorf("base64 under a key that looks like a number: %v", got)
	}

	regenerated := r.ok(alice, "secret_regenerate", map[string]any{"name": "demo-database", "keys": []string{"code"}})
	const note = "Files already written keep the old value until file_edit runs again."
	if regenerated["version"] != 2.0 || regenerated["note"] != note {
		t.Errorf("regenerate: %v", regenerated)
	}

	// The same file through the tool call, then by link.
	again := r.ok(alice, "file_edit", map[string]any{"content": file, "edits": edits(set("demo-database", "code", "data", "code"))})
	if again["note"] != nil {
		t.Errorf("note of a file with nothing lost: %v", again["note"])
	}
	file = again["content"].(string)
	r.learn(r.decrypt("team-a", file)["data"].(map[string]any)["code"])

	link := r.ok(alice, "file_edit", map[string]any{"edits": edits(set("demo-database", "code", "data", "other"))})
	token := tokenOf(t, link["command"].(string))
	if _, err := time.Parse(time.RFC3339, link["expires_at"].(string)); err != nil {
		t.Errorf("expires_at: %v", err)
	}
	status, body := r.upload(token, file)
	if status != http.StatusOK {
		t.Fatalf("upload: %d %s", status, body)
	}
	r.learn(r.decrypt("team-a", body)["data"].(map[string]any)["other"])
	// A spent link and an unknown one answer link_gone on the mounted route,
	// which also shows that the body deadline can be set through it: without
	// that the answer is internal.
	for _, gone := range []string{token, "unknown-link"} {
		if status, body := r.upload(gone, file); status != http.StatusGone || !strings.Contains(body, "link_gone") {
			t.Errorf("a link that is gone: %d %s", status, body)
		}
	}

	// Refusals, through the call and by link.
	edit := edits(set("demo-database", "code", "data", "code"))
	broken := "app: [" + marker + "\n"
	r.refused(alice, "invalid_file", "file_edit", map[string]any{"content": broken, "edits": edit})
	link = r.ok(alice, "file_edit", map[string]any{"edits": edit})
	if status, body := r.upload(tokenOf(t, link["command"].(string)), broken); status == http.StatusOK || !strings.Contains(body, "invalid_file") {
		t.Errorf("a broken file by link: %d %s", status, body)
	}
	foreign := strings.ReplaceAll(file, d.identities["team-a"].Recipient().String(), newIdentity(t).Recipient().String())
	r.refused(alice, "recipients_refused", "file_edit", map[string]any{"content": foreign, "edits": edit})
	r.refused(bob, "recipients_refused", "file_edit", map[string]any{"content": file, "edits": edits(set("other-relay", "code", "data", "code"))})
	r.refused(bob, "not_found: edits[0]", "file_edit", map[string]any{"content": file, "edits": edit})
	r.refused(alice, "bad_path: edits[0]", "file_edit", map[string]any{"content": file,
		"edits": edits(set("demo-database", "code", "app", "list", 0.5))})
	r.refused(alice, "invalid_input: arguments", "file_edit", map[string]any{"content": 7, "edits": edit})

	r.refused(alice, "invalid_input: arguments", "file_edit", map[string]any{"content": file,
		"edits": edits(map[string]any{"op": "set", "path": []any{"a"}, "value": "typed-by-an-agent"})})

	// A valid login refused for its tenant has its line too.
	wrong, err := http.NewRequest(http.MethodPost, base+"/t/team-b/mcp", strings.NewReader("{}"))
	must(t, err)
	answer, err := (&http.Client{Transport: bearer(d.issuer.Token(t, map[string]any{"sub": "sub-alice", "preferred_username": "alice", "groups": []string{"any-secrets-team-a"}}))}).Do(wrong)
	must(t, err)
	_ = answer.Body.Close()
	if answer.StatusCode != http.StatusForbidden {
		t.Errorf("another tenant: %d", answer.StatusCode)
	}
	r.calls++

	r.ok(alice, "secret_search", map[string]any{"query": "demo"})
	if deleted := r.ok(alice, "secret_delete", map[string]any{"name": "demo-database"}); deleted["note"] != note {
		t.Errorf("delete: %v", deleted)
	}
	r.refused(alice, "not_found", "secret_delete", map[string]any{"name": "demo-database"})

	// One request body is at most 1 MiB.
	big := strings.Repeat("a", 1<<20)
	req, err := http.NewRequest(http.MethodPost, base+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"`+big+`"}}`))
	must(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	res, err := (&http.Client{Transport: bearer(d.issuer.Token(t, map[string]any{"groups": []string{"any-secrets-team-a"}}))}).Do(req)
	must(t, err)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("a body over 1 MiB: %d", res.StatusCode)
	}

	check(t, r, log.String())
}

// check looks for what must not be anywhere, and at the audit lines.
func check(t *testing.T, r *run, log string) {
	t.Helper()
	var hidden []string
	for v := range r.values {
		sum := sha256.Sum256([]byte(v))
		hidden = append(hidden, v, base64.StdEncoding.EncodeToString([]byte(v)), hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(sum[:]))
	}
	said := strings.Join(r.said, "\n")
	places := map[string]string{"an answer or error": said, "the log": log}
	for where, text := range places {
		for i, h := range slices.Concat(hidden, r.tokens) {
			if strings.Contains(text, h) {
				t.Errorf("%s holds hidden text %d", where, i)
			}
		}
		for _, content := range []string{"ENC[", marker, "BEGIN AGE", "typed-by-an-agent"} {
			if strings.Contains(text, content) {
				t.Errorf("%s holds %q", where, content)
			}
		}
	}
	returned := strings.Join(r.files, "\n")
	for i, h := range hidden {
		if strings.Contains(returned, h) {
			t.Errorf("a file or command holds hidden text %d", i)
		}
	}

	var lines []map[string]any
	for line := range strings.Lines(log) {
		var l map[string]any
		must(t, json.Unmarshal([]byte(line), &l))
		if l["msg"] == "audit" {
			lines = append(lines, l)
		}
	}
	// A link upload is a call of its own.
	if len(lines) != r.calls {
		t.Errorf("%d audit lines for %d calls and uploads", len(lines), r.calls)
	}
	has := func(want map[string]any) {
		t.Helper()
		if !slices.ContainsFunc(lines, func(l map[string]any) bool {
			for k, v := range want {
				if fmt.Sprint(l[k]) != fmt.Sprint(v) {
					return false
				}
			}
			return true
		}) {
			t.Errorf("no audit line with %v", want)
		}
	}
	has(map[string]any{"tool": "file_edit", "by": "alice", "sub": "sub-alice", "tenant": "team-a", "lost_comments": 1.0, "link": false, "result": "ok"})
	has(map[string]any{"tool": "file_upload", "by": "alice", "sub": "sub-alice", "secrets": []any{"demo-database@2"}, "paths": []any{`["data","other"]`}, "link": true, "result": "ok"})
	has(map[string]any{"tool": "secret_regenerate", "secrets": []any{"demo-database@2"}, "result": "ok"})
	has(map[string]any{"tool": "mcp", "by": "alice", "sub": "sub-alice", "tenant": "team-b", "result": "forbidden"})
	has(map[string]any{"tool": "secret_generate", "by": "alice", "result": "invalid_input"})
	// Nobody is known for an unknown link: the line holds no caller.
	has(map[string]any{"tool": "file_upload", "by": nil, "sub": nil, "tenant": nil, "link": true, "result": "link_gone"})
}

func TestStartRefuses(t *testing.T) {
	refused := func(t *testing.T, d *deployment, code int, names string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		log := &logBuffer{}
		err := serveCommand(ctx, d, log)
		if got := cli.ExitCode(err); got != code {
			t.Fatalf("exit %d (%v), want %d", got, err, code)
		}
		if !strings.Contains(err.Error(), names) {
			t.Errorf("error %q does not name %s", err, names)
		}
		if serving.MatchString(log.String()) {
			t.Error("it listened")
		}
		for _, id := range d.identities {
			if strings.Contains(err.Error()+log.String(), id.String()) {
				t.Error("a private key is in the output")
			}
		}
	}
	t.Run("an age key that does not fit", func(t *testing.T) {
		d := deploy(t)
		write(t, filepath.Join(d.dir, "keys", "age-team-b.key"), newIdentity(t).String())
		refused(t, d, cli.ExitConfig, "team-b")
	})
	t.Run("a missing key file", func(t *testing.T) {
		d := deploy(t)
		must(t, os.Remove(filepath.Join(d.dir, "keys", "age-team-a.key")))
		refused(t, d, cli.ExitConfig, "team-a")
	})
	t.Run("a dict name that a generated secret has", func(t *testing.T) {
		d := deploy(t)
		ctx := context.Background()
		st, err := store.Open(ctx, config.Database{Driver: "sqlite", URL: d.db})
		must(t, err)
		raw, err := os.ReadFile(filepath.Join(d.dir, "keys", "master.key"))
		must(t, err)
		m, err := crypt.ParseMaster(raw)
		must(t, err)
		v, err := vault.Open(ctx, st, m, []domain.TenantID{"team-a", "team-b"})
		must(t, err)
		_, err = v.Generate(ctx, domain.Principal{Subject: "s", TenantID: "team-a"}, "mail-relay", "", map[string]vault.KeySpec{"code": {}})
		must(t, err)
		must(t, st.Close())
		refused(t, d, cli.ExitRuntime, "team-a/mail-relay")
	})
}
