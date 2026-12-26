package fileedit

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/szymonrychu/any-secrets/internal/domain"
)

func serve(t *testing.T, e *env) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("POST /files/{token}", e.svc)
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

// link makes a link and returns its path on the server.
func (e *env) link(t *testing.T, p domain.Principal, edits ...Spec) string {
	t.Helper()
	return e.linkFor(t, p, Request{Edits: edits})
}

func (e *env) linkFor(t *testing.T, p domain.Principal, r Request) string {
	t.Helper()
	command, _, _, err := e.svc.Link(ctx, p, r)
	must(t, err)
	_, rest, ok := strings.Cut(command, " "+publicURL)
	token, _, ok2 := strings.Cut(rest, " ")
	if !ok || !ok2 {
		t.Fatalf("command = %q", command)
	}
	want := "curl -sS --fail-with-body --data-binary @FILE " + publicURL + token + " -o FILE.new && mv FILE.new FILE"
	if command != want {
		t.Fatalf("command = %q", command)
	}
	return token
}

func upload(t *testing.T, s *httptest.Server, path string, content []byte) (int, string) {
	t.Helper()
	res, err := s.Client().Post(s.URL+path, "application/octet-stream", bytes.NewReader(content))
	if err != nil {
		t.Error(err)
		return 0, ""
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Error(err)
	}
	if res.StatusCode == http.StatusOK && (res.Header.Get("Content-Type") != "application/yaml" || res.Header.Get("Cache-Control") != "no-store") {
		t.Errorf("headers = %v", res.Header)
	}
	return res.StatusCode, string(body)
}

const gone = `{"error":"link_gone"}` + "\n"

// linked is an env with a secret, a file of team-a and a server.
func linked(t *testing.T) (*env, []byte, *httptest.Server) {
	t.Helper()
	e := setup(t)
	e.put(t, teamA, "demo", map[string]string{"color": "of-a"})
	return e, e.create(t, alice, "a: text\n", remove("a")), serve(t, e)
}

func TestUnknownLink(t *testing.T) {
	e := setup(t)
	s := serve(t, e)
	if status, body := upload(t, s, "/files/not-a-token", []byte("a: b\n")); status != http.StatusGone || body != gone {
		t.Errorf("%d %s", status, body)
	}
	entry := e.last(t)
	if entry.Tool != "file_upload" || entry.By != "" || entry.Err == nil || entry.Err.Error() != "link_gone" || len(entry.Used.Paths) != 0 {
		t.Errorf("audit = %+v", entry)
	}
}

// A caller without a link must not hold the connection by sending no body.
func TestSlowBodyWithoutALink(t *testing.T) {
	e := setup(t)
	e.svc.bodyDeadline = 200 * time.Millisecond
	s := serve(t, e)
	conn, err := net.Dial("tcp", s.Listener.Addr().String())
	must(t, err)
	defer func() { _ = conn.Close() }()
	_, err = io.WriteString(conn, "POST /files/unknown HTTP/1.1\r\nHost: example.test\r\nContent-Length: 200000\r\n\r\nx")
	must(t, err)
	must(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusGone {
		t.Errorf("status = %d", res.StatusCode)
	}
}

func TestLinksOfOneTenantKeepThoseOfAnother(t *testing.T) {
	e, file, s := linked(t)
	e.put(t, teamB, "demo", map[string]string{"color": "of-b"})
	other := e.create(t, bob, "a: text\n", remove("a"))
	ofB := e.link(t, bob, set("demo", "color", "b"))
	var ofA []string
	for range 101 {
		ofA = append(ofA, e.link(t, alice, set("demo", "color", "b")))
	}
	if status, body := upload(t, s, ofB, other); status != http.StatusOK {
		t.Errorf("link of team-b: %d %s", status, body)
	}
	if status, _ := upload(t, s, ofA[0], file); status != http.StatusGone {
		t.Errorf("oldest link of team-a: %d", status)
	}
	if status, body := upload(t, s, ofA[1], file); status != http.StatusOK {
		t.Errorf("second link of team-a: %d %s", status, body)
	}
}

// The caller learns how many of its comments the returned file does not hold.
func TestLostCommentsAreCounted(t *testing.T) {
	e := setup(t)
	s := serve(t, e)
	r := Request{Create: true, Edits: []Spec{remove("b")}}
	skeleton := []byte("a: {} # gone\nb: text\n")

	_, used, err := e.svc.Edit(ctx, alice, r, skeleton)
	must(t, err)
	if used.LostComments != 1 {
		t.Errorf("returned: %d comments lost, want 1", used.LostComments)
	}
	if status, body := upload(t, s, e.linkFor(t, alice, r), skeleton); status != http.StatusOK {
		t.Fatalf("%d %s", status, body)
	}
	if got := e.last(t).Used.LostComments; got != 1 {
		t.Errorf("audit of the upload: %d comments lost, want 1", got)
	}
}

func TestLinkWorksOnce(t *testing.T) {
	e, file, s := linked(t)
	path := e.link(t, alice, set("demo", "color", "b"))
	status, body := upload(t, s, path, file)
	if status != http.StatusOK || e.decrypt(t, alice, []byte(body))["b"] != "of-a" {
		t.Fatalf("%d %s", status, body)
	}
	if entry := e.last(t); !entry.Link || entry.By != "alice" || entry.Err != nil || len(entry.Used.Secrets) != 1 || entry.Used.Secrets[0] != "demo@1" {
		t.Errorf("audit of the upload = %+v", entry)
	}
	if status, body := upload(t, s, path, file); status != http.StatusGone || body != gone {
		t.Errorf("second upload: %d %s", status, body)
	}
}

func TestLinkIsSpentByABrokenFile(t *testing.T) {
	e, file, s := linked(t)
	path := e.link(t, alice, set("demo", "color", "b"))
	if status, body := upload(t, s, path, []byte("a: [")); status != http.StatusUnprocessableEntity || body != `{"error":"invalid_file"}`+"\n" {
		t.Errorf("broken file: %d %s", status, body)
	}
	if status, body := upload(t, s, path, file); status != http.StatusGone || body != gone {
		t.Errorf("after it: %d %s", status, body)
	}
}

func TestLinkEndsAfterTenMinutes(t *testing.T) {
	e, file, s := linked(t)
	now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	e.svc.now = func() time.Time { return now }
	_, expires, _, err := e.svc.Link(ctx, alice, Request{Edits: []Spec{set("demo", "color", "b")}})
	must(t, err)
	if !expires.Equal(now.Add(10 * time.Minute)) {
		t.Errorf("expires = %v", expires)
	}
	early, late := e.link(t, alice, set("demo", "color", "b")), e.link(t, alice, set("demo", "color", "b"))
	now = now.Add(10*time.Minute - time.Second)
	if status, body := upload(t, s, early, file); status != http.StatusOK {
		t.Errorf("before the end: %d %s", status, body)
	}
	now = now.Add(time.Second)
	if status, body := upload(t, s, late, file); status != http.StatusGone || body != gone {
		t.Errorf("at the end: %d %s", status, body)
	}
}

func TestTwoUploadsAtOnce(t *testing.T) {
	e, file, s := linked(t)
	path := e.link(t, alice, set("demo", "color", "b"))
	var wg sync.WaitGroup
	statuses := make([]int, 2)
	for i := range statuses {
		wg.Go(func() { statuses[i], _ = upload(t, s, path, file) })
	}
	wg.Wait()
	if statuses[0]+statuses[1] != http.StatusOK+http.StatusGone {
		t.Errorf("statuses = %v", statuses)
	}
}

func TestLinkEditsOnlyItsTenant(t *testing.T) {
	e, file, s := linked(t)
	e.put(t, teamB, "demo", map[string]string{"color": "of-b"})
	other := e.create(t, bob, "a: text\n", remove("a"))

	if status, body := upload(t, s, e.link(t, alice, set("demo", "color", "b")), other); status != http.StatusUnprocessableEntity || body != `{"error":"recipients_refused"}`+"\n" {
		t.Errorf("file of the other tenant: %d %s", status, body)
	}
	status, body := upload(t, s, e.link(t, alice, set("demo", "color", "b")), file)
	if status != http.StatusOK || e.decrypt(t, alice, []byte(body))["b"] != "of-a" {
		t.Errorf("file of its tenant: %d %s", status, body)
	}
}
