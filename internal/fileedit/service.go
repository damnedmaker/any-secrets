// Package fileedit puts stored secrets into a SOPS file of an untrusted caller.
// It joins the stored secrets, the register of returned files and the editing of
// one file. No error or audit entry holds a value, file content or a link token.
package fileedit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/szymonrychu/any-secrets/internal/domain"
	"github.com/szymonrychu/any-secrets/internal/sopsfile"
	"github.com/szymonrychu/any-secrets/internal/store"
	"github.com/szymonrychu/any-secrets/internal/vault"
)

const (
	maxEdits   = 64
	maxPattern = 4096
	// maxPathText is the most bytes of one path in an audit entry.
	maxPathText = 512
	// maxAtOnce is how many files are worked on at once. One takes a multiple
	// of its size in memory, and the pod has little.
	maxAtOnce = 4

	opSet    = "set"
	opRemove = "remove"

	toolEdit   = "file_edit"
	toolUpload = "file_upload"
)

// Spec is one edit as the caller asks for it. A set takes the value of one key
// of a secret, or a pattern around keys of it.
type Spec struct {
	Op string
	// Path holds string keys and int list indexes.
	Path                 []any
	Secret, Key, Pattern string
	Base64               bool
}

// Request is the edits of one file; with Create the file is a plain skeleton.
type Request struct {
	Create bool
	Edits  []Spec
}

// Used is what a call touched, for the audit line: secrets as "name@version",
// without the version when no value was opened, and paths as JSON lists.
// LostComments counts the comment lines of the caller's file that the returned
// one does not hold.
type Used struct {
	Secrets      []string
	Paths        []string
	LostComments int
}

// Entry is what the audit callback gets for one call or upload. Link says that
// the call made a link or came through one.
type Entry struct {
	Tool, By string
	// Sub is the subject of the caller.
	Sub    string
	Tenant domain.TenantID
	Used   Used
	Link   bool
	Err    error
}

// Service edits files.
type Service struct {
	store     *store.Store
	vault     *vault.Vault
	keys      map[domain.TenantID]sopsfile.Keys
	publicURL string
	audit     func(Entry)
	now       func() time.Time
	links     links
	// slots holds one entry for every file that is being worked on.
	slots        chan struct{}
	bodyDeadline time.Duration
}

// New makes the service; audit is called once for every call and upload.
func New(st *store.Store, v *vault.Vault, keys map[domain.TenantID]sopsfile.Keys, publicURL string, audit func(Entry)) *Service {
	return &Service{
		store: st, vault: v, keys: keys, publicURL: strings.TrimRight(publicURL, "/"), audit: audit, now: time.Now,
		slots: make(chan struct{}, maxAtOnce), bodyDeadline: bodyDeadline,
	}
}

// Edit applies the request to content and returns the file, encrypted under a
// new data key.
func (s *Service) Edit(ctx context.Context, p domain.Principal, r Request, content []byte) ([]byte, Used, error) {
	used := usedBy(r)
	out, err := s.run(ctx, p, r, content, &used)
	s.record(toolEdit, p, used, false, err)
	return out, used, err
}

func (s *Service) record(tool string, p domain.Principal, used Used, link bool, err error) {
	s.audit(Entry{Tool: tool, By: p.By(), Sub: p.Subject, Tenant: p.TenantID, Used: used, Link: link, Err: err})
}

// run is one edit of one file. The order of its steps is the protection: the
// register is asked after the data key is known and before anything is
// decrypted, and a file is returned only after it is registered.
func (s *Service) run(ctx context.Context, p domain.Principal, r Request, content []byte, used *Used) (out []byte, err error) {
	defer func() {
		if recover() != nil {
			out, err = nil, domain.Refuse(domain.CodeInternal)
		}
		err = safe(err)
	}()

	keys, err := s.check(ctx, p, r)
	if err != nil {
		return nil, err
	}
	// Taken only now: the request is checked and the body, if any, is read.
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	load := func() (*sopsfile.File, error) { return sopsfile.Load(content, keys) }
	if r.Create {
		load = func() (*sopsfile.File, error) { return sopsfile.Skeleton(content) }
	}
	f, err := load()
	if err != nil {
		return nil, err
	}
	tenantKey := s.vault.TenantKey(p.TenantID)
	if !r.Create {
		if err := s.unchanged(ctx, p.TenantID, tenantKey.FileMAC(f.DataKey()), f.Digest()); err != nil {
			return nil, err
		}
	}
	if err := f.Decrypt(); err != nil {
		return nil, err
	}
	edits, err := s.resolve(ctx, p.TenantID, r.Edits, used)
	if err != nil {
		return nil, err
	}
	if err := f.Apply(edits); err != nil {
		return nil, err
	}
	sealed, err := f.Seal(keys, s.now())
	if err != nil {
		return nil, err
	}
	used.LostComments = sealed.LostComments
	err = s.store.Tx(ctx, func(tx *store.Tx) error {
		return tx.PutFile(ctx, p.TenantID, tenantKey.FileMAC(sealed.DataKey), sealed.Digest)
	})
	if err != nil {
		return nil, err
	}
	return sealed.Content, nil
}

// check looks at the request alone, before any file: the shape of every edit,
// then the paths, then that the named secrets and keys exist.
func (s *Service) check(ctx context.Context, p domain.Principal, r Request) (sopsfile.Keys, error) {
	keys, ok := s.keys[p.TenantID]
	if !ok || s.vault.TenantKey(p.TenantID) == nil {
		return keys, domain.Refuse(domain.CodeForbidden)
	}
	if len(r.Edits) == 0 || len(r.Edits) > maxEdits {
		return keys, domain.RefuseAt(domain.CodeInvalidInput, "edits")
	}
	for i, e := range r.Edits {
		if !wellFormed(e) {
			return keys, domain.RefuseAt(domain.CodeInvalidInput, at(i))
		}
	}
	for i, e := range r.Edits {
		if sopsfile.CheckPath(e.Path) != nil {
			return keys, domain.RefuseAt(domain.CodeBadPath, at(i))
		}
	}
	for i, e := range r.Edits {
		if e.Op != opSet {
			continue
		}
		names := []string{e.Key}
		if e.Pattern != "" {
			names = keysOf(e.Pattern)
		}
		if err := s.vault.Check(ctx, p.TenantID, e.Secret, names); err != nil {
			return keys, placed(err, i)
		}
	}
	return keys, nil
}

func wellFormed(e Spec) bool {
	switch e.Op {
	case opRemove:
		return e.Secret == "" && e.Key == "" && e.Pattern == "" && !e.Base64
	case opSet:
		if e.Secret == "" || (e.Key == "") == (e.Pattern == "") {
			return false
		}
		return e.Pattern == "" || utf8.RuneCountInString(e.Pattern) <= maxPattern && placeholder.MatchString(e.Pattern)
	}
	return false
}

// unchanged refuses a file under a data key that was returned before with other
// content: its ciphertexts were moved, and the MAC would answer a guess.
func (s *Service) unchanged(ctx context.Context, t domain.TenantID, keyHMAC, digest []byte) error {
	return s.store.Read(ctx, func(tx *store.Tx) error {
		was, known, err := tx.FileDigest(ctx, t, keyHMAC)
		if err != nil {
			return err
		}
		if known && !bytes.Equal(was, digest) {
			return domain.Refuse(domain.CodeFileChanged)
		}
		return nil
	})
}

// resolve opens each named secret once and fills in the values.
func (s *Service) resolve(ctx context.Context, t domain.TenantID, specs []Spec, used *Used) ([]sopsfile.Edit, error) {
	secrets := map[string]vault.Resolved{}
	edits := make([]sopsfile.Edit, len(specs))
	total := 0
	for i, e := range specs {
		edits[i] = sopsfile.Edit{Remove: e.Op == opRemove, Path: e.Path}
		if e.Op != opSet {
			continue
		}
		secret, ok := secrets[e.Secret]
		if !ok {
			var err error
			if secret, err = s.vault.Resolve(ctx, t, e.Secret); err != nil {
				return nil, placed(err, i)
			}
			secrets[e.Secret] = secret
			if n := slices.Index(used.Secrets, e.Secret); n >= 0 {
				used.Secrets[n] = fmt.Sprintf("%s@%d", e.Secret, secret.Version)
			}
		}
		pattern := e.Pattern
		if pattern == "" {
			pattern = "{" + e.Key + "}"
		}
		for _, k := range keysOf(pattern) {
			if _, ok := secret.Values[k]; !ok {
				return nil, domain.RefuseAt(domain.CodeNotFound, at(i))
			}
		}
		// Many placeholders times a long value would take far more memory than
		// any file may hold.
		value, ok := fill(pattern, secret.Values, sopsfile.MaxFile-total)
		if !ok {
			return nil, domain.RefuseAt(domain.CodeTooLarge, at(i))
		}
		total += len(value)
		if e.Base64 {
			value = base64.StdEncoding.EncodeToString([]byte(value))
		}
		edits[i].Value = value
	}
	return edits, nil
}

func at(i int) string { return fmt.Sprintf("edits[%d]", i) }

// placed adds the edit to a refusal of the vault.
func placed(err error, i int) error {
	if domain.CodeOf(err) == domain.CodeNotFound {
		return domain.RefuseAt(domain.CodeNotFound, at(i))
	}
	return err
}

// safe keeps a refusal and turns every other error into internal. The text of a
// library error can quote what it worked on, so only its type is kept.
func safe(err error) error {
	if err == nil {
		return nil
	}
	var refusal *domain.Error
	if errors.As(err, &refusal) {
		return refusal
	}
	for next := errors.Unwrap(err); next != nil; next = errors.Unwrap(err) {
		err = next
	}
	return fmt.Errorf("%w (%T)", domain.Refuse(domain.CodeInternal), err)
}

// usedBy is what the request names, known before any check: only names that can
// be a secret's, and no more than a request may hold.
func usedBy(r Request) Used {
	var u Used
	for _, e := range r.Edits[:min(len(r.Edits), maxEdits)] {
		text, err := json.Marshal(e.Path)
		if err != nil {
			text = []byte("?")
		}
		u.Paths = append(u.Paths, strings.ToValidUTF8(string(text[:min(len(text), maxPathText)]), ""))
		if domain.ValidName(e.Secret) && !slices.Contains(u.Secrets, e.Secret) {
			u.Secrets = append(u.Secrets, e.Secret)
		}
	}
	return u
}
