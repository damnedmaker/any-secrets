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
	tokenSize    = 32
	bodyDeadline = 30 * time.Second
	// Links are kept in memory: their number per tenant and the size of the
	// request each one holds are bounded.
	maxTenantLinks = 100
	maxLinkSize    = 64 << 10
	editSize       = 128
	partSize       = 64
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

// add keeps a new link. Ended links are dropped, and the oldest of its tenant
// when that one has its full number: no tenant pushes out the links of another.
func (l *links) add(n *link, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byID == nil {
		l.byID = map[[sha256.Size]byte]*list.Element{}
	}
	var oldest *list.Element
	count := 0
	for e, next := l.order.Front(), (*list.Element)(nil); e != nil; e = next {
		next = e.Next()
		switch old := e.Value.(*link); {
		case !now.Before(old.expires):
			l.drop(e)
		case old.p.TenantID == n.p.TenantID:
			if count++; oldest == nil {
				oldest = e
			}
		}
	}
	if count >= maxTenantLinks {
		l.drop(oldest)
	}
	l.byID[n.id] = l.order.PushBack(n)
}

func (l *links) drop(e *list.Element) *link {
	n := l.order.Remove(e).(*link)
	delete(l.byID, n.id)
	return n
}

// requestSize is what a kept request counts as.
func requestSize(r Request) int {
	size := 0
	for _, e := range r.Edits {
		size += editSize + len(e.Secret) + len(e.Key) + len(e.Pattern)
		for _, part := range e.Path {
			name, _ := part.(string)
			size += partSize + len(name)
		}
	}
	return size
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
	n := l.drop(e)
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
	if requestSize(r) > maxLinkSize {
		return "", time.Time{}, used, domain.RefuseAt(domain.CodeTooLarge, "edits")
	}
	raw := make([]byte, tokenSize)
	_, _ = rand.Read(raw) // never fails: it ends the process instead
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := s.now()
	expires = now.Add(linkTTL)
	s.links.add(&link{id: sha256.Sum256([]byte(token)), p: p, r: r, expires: expires}, now)
	command = "curl -sS --fail-with-body --data-binary @FILE " + s.publicURL + "/files/" + token + " -o FILE.new && mv FILE.new FILE"
	return command, expires, used, nil
}

// ServeHTTP takes one upload at POST /files/{token} and answers with the edited
// file.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// For every caller, with a link or not: the server reads what is left of a
	// body before it sends an answer.
	conn := http.NewResponseController(w)
	deadline := conn.SetReadDeadline(time.Now().Add(s.bodyDeadline))
	w.Header().Set("Cache-Control", "no-store")
	if deadline != nil {
		s.refuseUnknown(w, safe(deadline))
		return
	}
	// The link is gone before the body is read, so no second upload can use it.
	l, ok := s.links.take(r.PathValue("token"), s.now())
	if !ok {
		s.refuseUnknown(w, domain.Refuse(domain.CodeLinkGone))
		return
	}
	used := usedBy(l.r)
	var out []byte
	content, err := readBody(w, r, conn)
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

// refuseUnknown answers an upload that no caller is known for; the audit entry
// holds the code alone.
func (s *Service) refuseUnknown(w http.ResponseWriter, err error) {
	s.audit(Entry{Tool: toolUpload, Link: true, Err: err})
	refuse(w, err)
}

func readBody(w http.ResponseWriter, r *http.Request, conn *http.ResponseController) ([]byte, error) {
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
