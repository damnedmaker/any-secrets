package fileedit

import (
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/szymonrychu/any-secrets/internal/domain"
	"github.com/szymonrychu/any-secrets/internal/sopsfile"
)

const (
	linkTTL      = 10 * time.Minute
	maxLinks     = 1000
	tokenSize    = 32
	bodyDeadline = 30 * time.Second
)

// link is one upload that was asked for. It is the login of that upload.
type link struct {
	id      [sha256.Size]byte // of the token, which is not kept
	p       domain.Principal
	r       Request
	expires time.Time
}

// links are the open links, in memory, the oldest first.
type links struct {
	mu    sync.Mutex
	byID  map[[sha256.Size]byte]*list.Element
	order list.List // of *link
}

func (l *links) add(n *link) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byID == nil {
		l.byID = map[[sha256.Size]byte]*list.Element{}
	}
	if l.order.Len() >= maxLinks {
		delete(l.byID, l.order.Remove(l.order.Front()).(*link).id)
	}
	l.byID[n.id] = l.order.PushBack(n)
}

// take removes the link of the token and returns it unless it has ended.
func (l *links) take(token string, now time.Time) (*link, bool) {
	id := sha256.Sum256([]byte(token))
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.byID[id]
	if !ok {
		return nil, false
	}
	delete(l.byID, id)
	n := l.order.Remove(e).(*link)
	return n, now.Before(n.expires)
}

// Link checks the request and returns a curl command that uploads a file for it,
// once and until expires.
func (s *Service) Link(ctx context.Context, p domain.Principal, r Request) (command string, expires time.Time, used Used, err error) {
	r.Edits = slices.Clone(r.Edits)
	for i := range r.Edits {
		r.Edits[i].Path = slices.Clone(r.Edits[i].Path)
	}
	used = usedBy(r)
	defer func() {
		if recover() != nil {
			command, expires, err = "", time.Time{}, domain.Refuse(domain.CodeInternal)
		}
		err = safe(err)
		s.record(toolEdit, p, used, true, err)
	}()
	if _, err := s.check(ctx, p, r); err != nil {
		return "", time.Time{}, used, err
	}
	raw := make([]byte, tokenSize)
	_, _ = rand.Read(raw) // never fails: it ends the process instead
	token := base64.RawURLEncoding.EncodeToString(raw)
	expires = s.now().Add(linkTTL)
	s.links.add(&link{id: sha256.Sum256([]byte(token)), p: p, r: r, expires: expires})
	command = "curl -sS --fail-with-body --data-binary @FILE " + s.publicURL + "/files/" + token + " -o FILE.new && mv FILE.new FILE"
	return command, expires, used, nil
}

// ServeHTTP takes one upload at POST /files/{token} and answers with the edited
// file.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// The link is gone before the body is read, so no second upload can use it.
	l, ok := s.links.take(r.PathValue("token"), s.now())
	if !ok {
		refuse(w, domain.Refuse(domain.CodeLinkGone))
		return
	}
	used := usedBy(l.r)
	var out []byte
	content, err := readBody(w, r)
	if err == nil {
		out, err = s.run(r.Context(), l.p, l.r, content, &used)
	}
	s.record(toolUpload, l.p, used, true, err)
	if err != nil {
		refuse(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(out)
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	// A writer without deadlines, as in a test recorder, has no slow caller.
	conn := http.NewResponseController(w)
	_ = conn.SetReadDeadline(time.Now().Add(bodyDeadline))
	content, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sopsfile.MaxFile))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		return nil, domain.Refuse(domain.CodeTooLarge)
	case err != nil:
		return nil, domain.Refuse(domain.CodeInvalidInput)
	}
	// Left in place, the deadline would end the request while it is worked on.
	_ = conn.SetReadDeadline(time.Time{})
	return content, nil
}

func refuse(w http.ResponseWriter, err error) {
	body := struct {
		Error domain.Code `json:"error"`
		At    string      `json:"at,omitempty"`
	}{Error: domain.CodeOf(err)}
	var e *domain.Error
	if errors.As(err, &e) {
		body.At = e.At
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(body.Error.Status())
	_ = json.NewEncoder(w).Encode(body)
}
