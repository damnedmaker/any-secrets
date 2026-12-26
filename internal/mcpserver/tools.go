package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/szymonrychu/any-secrets/internal/domain"
	"github.com/szymonrychu/any-secrets/internal/fileedit"
	"github.com/szymonrychu/any-secrets/internal/vault"
)

const (
	staleNote = "Files already written keep the old value until file_edit runs again."

	fileEditDescription = "Puts stored secrets into a SOPS encrypted YAML file and returns the file, still encrypted. " +
		"Leave content out: you get a curl command, replace FILE with the path of your file and run it. " +
		"This is the safe way; long ciphertext copied by a model breaks. The link works once and for 10 minutes; " +
		"if it fails, FILE.new holds the error code. create: true takes a plaintext YAML skeleton without secret values. " +
		"Every encrypted line changes with each edit. file_changed: somebody edited the encrypted file by hand, " +
		"ask the owner to encrypt it again. recipients_refused: the file is not one of this tenant. " +
		"Some comments, for example after an empty map, are lost by the YAML library."
)

type searchInput struct {
	Query string `json:"query,omitempty" jsonschema:"part of a name or description; empty lists all"`
}

type secretInfo struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Keys        []string `json:"keys"`
	Origin      string   `json:"origin"`
	Version     int      `json:"version"`
	UpdatedAt   string   `json:"updated_at"`
}

type searchOutput struct {
	Secrets []secretInfo `json:"secrets"`
}

type keySpec struct {
	Length  int    `json:"length,omitempty" jsonschema:"16 to 128, default 32"`
	Charset string `json:"charset,omitempty" jsonschema:"alnum (default), hex or base64"`
}

type generateInput struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty" jsonschema:"one line of at most 300 characters"`
	Keys        keyMap `json:"keys" jsonschema:"the values to make, by key name"`
}

type regenerateInput struct {
	Name string  `json:"name"`
	Keys keyList `json:"keys"`
}

type deleteInput struct {
	Name string `json:"name"`
}

type changedOutput struct {
	Name    string   `json:"name"`
	Keys    []string `json:"keys"`
	Origin  string   `json:"origin"`
	Version int      `json:"version"`
	Note    string   `json:"note,omitempty"`
}

// The most entries of the lists of the arguments, those of fileedit, sopsfile
// and vault. A longer list is refused before its entries are decoded: a request
// holds far more of them than the server has memory for.
const (
	maxEdits = 64
	maxParts = 32
	maxKeys  = 32
)

// errLongPath is a path of more than maxParts.
var errLongPath = errors.New("the path is too long")

// entries splits a JSON list, refusing with over one of more than limit.
func entries(b []byte, limit int, over error) ([]json.RawMessage, error) {
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	if len(raw) > limit {
		return nil, over
	}
	return raw, nil
}

type editList []editInput

// UnmarshalJSON reads each edit as strictly as the arguments are read.
func (l *editList) UnmarshalJSON(b []byte) error {
	raw, err := entries(b, maxEdits, domain.RefuseAt(domain.CodeInvalidInput, "edits"))
	if err != nil {
		return err
	}
	*l = make(editList, len(raw))
	for i, r := range raw {
		if err := decode(r, &(*l)[i]); err != nil {
			if errors.Is(err, errLongPath) {
				return domain.RefuseAt(domain.CodeBadPath, fmt.Sprintf("edits[%d]", i))
			}
			return err
		}
	}
	return nil
}

type pathList []pathPart

func (l *pathList) UnmarshalJSON(b []byte) error {
	raw, err := entries(b, maxParts, errLongPath)
	if err != nil {
		return err
	}
	*l = make(pathList, len(raw))
	for i, r := range raw {
		if err := (*l)[i].UnmarshalJSON(r); err != nil {
			return err
		}
	}
	return nil
}

type keyList []string

func (l *keyList) UnmarshalJSON(b []byte) error {
	raw, err := entries(b, maxKeys, domain.RefuseAt(domain.CodeInvalidInput, "keys"))
	if err != nil {
		return err
	}
	*l = make(keyList, len(raw))
	for i, r := range raw {
		if err := json.Unmarshal(r, &(*l)[i]); err != nil {
			return err
		}
	}
	return nil
}

type keyMap map[string]keySpec

func (m *keyMap) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if len(raw) > maxKeys {
		return domain.RefuseAt(domain.CodeInvalidInput, "keys")
	}
	*m = make(keyMap, len(raw))
	for name, r := range raw {
		var k keySpec
		if err := decode(r, &k); err != nil {
			return err
		}
		(*m)[name] = k
	}
	return nil
}

// pathPart is one step of a path: a key name or a list index.
type pathPart struct{ v any }

// UnmarshalJSON keeps a string a string and makes a whole number an int. Any
// other value is no step of a path and is refused as bad_path.
func (p *pathPart) UnmarshalJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return err
	}
	p.v = nil
	switch v := v.(type) {
	case string:
		p.v = v
	case json.Number:
		p.v = index(v)
	}
	return nil
}

// index is n as an int when it is a whole number, else as a float64.
func index(n json.Number) any {
	if i, err := strconv.Atoi(n.String()); err == nil {
		return i
	}
	f, err := n.Float64()
	if err == nil && f == math.Trunc(f) && math.Abs(f) <= math.MaxInt32 {
		return int(f)
	}
	return f
}

type editInput struct {
	Op      string   `json:"op" jsonschema:"set or remove"`
	Path    pathList `json:"path" jsonschema:"map keys and list indexes"`
	Secret  string   `json:"secret,omitempty"`
	Key     string   `json:"key,omitempty" jsonschema:"the key of the secret; this or pattern"`
	Pattern string   `json:"pattern,omitempty" jsonschema:"text around {key} placeholders of the secret"`
	Base64  bool     `json:"base64,omitempty" jsonschema:"for the data block of a Kubernetes Secret"`
}

type fileEditInput struct {
	Content *string  `json:"content,omitempty" jsonschema:"the encrypted file; leave out to get a link"`
	Create  bool     `json:"create,omitempty"`
	Edits   editList `json:"edits"`
}

type fileEditOutput struct {
	Content   string `json:"content,omitempty"`
	Note      string `json:"note,omitempty"`
	Command   string `json:"command,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

func register(s *mcp.Server, o Options) {
	add(s, o, &mcp.Tool{Name: "secret_search", Description: "Lists the stored secrets: names, descriptions, key names and origin. Never values."}, false, o.search)
	add(s, o, &mcp.Tool{Name: "secret_generate", Description: "Stores a new secret with random values made by the server. No value is returned; use file_edit to put it into a file."}, false, o.generate)
	add(s, o, &mcp.Tool{Name: "secret_regenerate", Description: "Gives keys of a generated secret new random values. " + staleNote}, false, o.regenerate)
	add(s, o, &mcp.Tool{Name: "secret_delete", Description: "Deletes a generated secret. " + staleNote}, false, o.remove)
	add(s, o, &mcp.Tool{Name: "file_edit", Description: fileEditDescription}, true, o.fileEdit)
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func (o Options) search(ctx context.Context, p domain.Principal, in searchInput, _ *fileedit.Used) (searchOutput, error) {
	found, err := o.Vault.Search(ctx, p, in.Query)
	if err != nil {
		return searchOutput{}, err
	}
	out := searchOutput{Secrets: []secretInfo{}}
	for _, i := range found {
		out.Secrets = append(out.Secrets, secretInfo{Name: i.Name, Description: i.Description, Keys: i.Keys,
			Origin: i.Origin, Version: i.Version, UpdatedAt: stamp(i.UpdatedAt)})
	}
	return out, nil
}

// named notes the secret a call is about, only if the name can be one.
func named(used *fileedit.Used, name string) {
	if domain.ValidName(name) {
		used.Secrets = []string{name}
	}
}

// changed is the answer about a secret that a call made, changed or deleted.
func changed(used *fileedit.Used, i vault.Info, note string, err error) (changedOutput, error) {
	if err != nil {
		return changedOutput{}, err
	}
	used.Secrets = []string{fmt.Sprintf("%s@%d", i.Name, i.Version)}
	return changedOutput{Name: i.Name, Keys: i.Keys, Origin: i.Origin, Version: i.Version, Note: note}, nil
}

func (o Options) generate(ctx context.Context, p domain.Principal, in generateInput, used *fileedit.Used) (changedOutput, error) {
	named(used, in.Name)
	keys := map[string]vault.KeySpec{}
	for name, k := range in.Keys {
		keys[name] = vault.KeySpec{Length: k.Length, Charset: k.Charset}
	}
	i, err := o.Vault.Generate(ctx, p, in.Name, in.Description, keys)
	return changed(used, i, "", err)
}

func (o Options) regenerate(ctx context.Context, p domain.Principal, in regenerateInput, used *fileedit.Used) (changedOutput, error) {
	named(used, in.Name)
	i, err := o.Vault.Regenerate(ctx, p, in.Name, in.Keys)
	return changed(used, i, staleNote, err)
}

func (o Options) remove(ctx context.Context, p domain.Principal, in deleteInput, used *fileedit.Used) (changedOutput, error) {
	named(used, in.Name)
	i, err := o.Vault.Delete(ctx, p, in.Name)
	return changed(used, i, staleNote, err)
}

// fileEdit edits the file of the call, or without one returns a link to upload it.
func (o Options) fileEdit(ctx context.Context, p domain.Principal, in fileEditInput, _ *fileedit.Used) (fileEditOutput, error) {
	r := fileedit.Request{Create: in.Create, Edits: make([]fileedit.Spec, len(in.Edits))}
	for i, e := range in.Edits {
		path := make([]any, len(e.Path))
		for j, part := range e.Path {
			path[j] = part.v
		}
		r.Edits[i] = fileedit.Spec{Op: e.Op, Path: path, Secret: e.Secret, Key: e.Key, Pattern: e.Pattern, Base64: e.Base64}
	}
	if in.Content == nil {
		command, expires, _, err := o.Files.Link(ctx, p, r)
		if err != nil {
			return fileEditOutput{}, err
		}
		return fileEditOutput{Command: command, ExpiresAt: stamp(expires)}, nil
	}
	content, used, err := o.Files.Edit(ctx, p, r, []byte(*in.Content))
	if err != nil {
		return fileEditOutput{}, err
	}
	out := fileEditOutput{Content: string(content)}
	if used.LostComments > 0 {
		out.Note = fmt.Sprintf("%d comments of the file could not be kept.", used.LostComments)
	}
	return out, nil
}
