// Package mcpserver exposes the stored secrets and file edits as MCP tools on the
// official go-sdk, over stateless streamable HTTP. No tool returns a value or
// takes one.
package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"sync"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/damnedmaker/any-secrets/internal/domain"
	"github.com/damnedmaker/any-secrets/internal/fileedit"
	"github.com/damnedmaker/any-secrets/internal/vault"
	"github.com/damnedmaker/any-secrets/internal/version"
)

const (
	// maxBody bounds one HTTP request body.
	maxBody = 1 << 20
	// maxAtOnce is how many requests are worked on at once: each takes many
	// times its size in memory.
	maxAtOnce = 8
	// maxPerTenant is how many requests of one tenant may be read, wait or be
	// worked on: each holds its body in memory.
	maxPerTenant = 16
)

// PrincipalFunc returns the authenticated caller of a request.
type PrincipalFunc func(ctx context.Context) (domain.Principal, bool)

// Options are what the tools run on.
type Options struct {
	Vault     *vault.Vault
	Files     *fileedit.Service
	Principal PrincipalFunc
	// Audit gets the entry of every call that Files does not record itself.
	Audit func(fileedit.Entry)
}

// Handler serves the tools. The caller authenticates the request before it
// reaches the handler.
func Handler(o Options) http.Handler {
	// The SDK logs method errors, which can quote a request, so it logs nothing.
	quiet := slog.New(slog.DiscardHandler)
	s := mcp.NewServer(&mcp.Implementation{Name: "any-secrets", Version: version.Version}, &mcp.ServerOptions{Logger: quiet})
	register(s, o)
	return limited(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s },
		&mcp.StreamableHTTPOptions{Stateless: true, JSONResponse: true, Logger: quiet}), o.Principal)
}

// counts are the requests of each tenant that are in the handler.
type counts struct {
	mu sync.Mutex
	n  map[domain.TenantID]int
}

// take counts one more request of t, unless it has maxPerTenant.
func (c *counts) take(t domain.TenantID) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n[t] >= maxPerTenant {
		return false
	}
	c.n[t]++
	return true
}

func (c *counts) give(t domain.TenantID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n[t]--
}

// limited refuses the next request of a tenant that has maxPerTenant in the
// handler, reads the body, at most maxBody, refuses a batch, which would run all
// its calls in one place, and then lets at most maxAtOnce requests be worked on.
// A slow body holds no such place.
func limited(h http.Handler, principal PrincipalFunc) http.Handler {
	slots := make(chan struct{}, maxAtOnce)
	held := &counts{n: map[domain.TenantID]int{}}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, _ := principal(r.Context())
		if !held.take(p.TenantID) {
			// Else the server reads the body before it sends the answer.
			w.Header().Set("Connection", "close")
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}
		defer held.give(p.TenantID)
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			status := http.StatusBadRequest
			var over *http.MaxBytesError
			if errors.As(err, &over) {
				status = http.StatusRequestEntityTooLarge
			}
			http.Error(w, http.StatusText(status), status)
			return
		}
		if start := bytes.TrimLeft(body, " \t\r\n"); len(start) > 0 && start[0] == '[' {
			http.Error(w, "batches are not supported", http.StatusBadRequest)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-r.Context().Done():
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		h.ServeHTTP(w, r)
	})
}

// toolFunc runs one tool and notes in used what it touched.
type toolFunc[In, Out any] func(ctx context.Context, p domain.Principal, in In, used *fileedit.Used) (Out, error)

// add registers f as a tool. It decodes the arguments itself, so that every call
// has its audit line and no refusal quotes the arguments. A tool that records
// its own calls is audited here only when its arguments are refused.
func add[In, Out any](s *mcp.Server, o Options, tool *mcp.Tool, records bool, f toolFunc[In, Out]) {
	tool.InputSchema = schemaFor[In]()
	tool.OutputSchema = schemaFor[Out]()
	s.AddTool(tool, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		p, ok := o.Principal(ctx)
		var in In
		var used fileedit.Used
		var out Out
		var err error
		recorded := false
		switch bad := decode(req.Params.Arguments, &in); {
		case !ok:
			err = domain.Refuse(domain.CodeForbidden)
		case bad != nil:
			err = refused(bad)
		default:
			recorded = records
			out, err = guarded(ctx, p, in, &used, f)
		}
		if !recorded {
			o.Audit(fileedit.Entry{Tool: tool.Name, By: p.By(), Sub: p.Subject, Tenant: p.TenantID, Used: used, Err: err})
		}
		res := &mcp.CallToolResult{}
		var text []byte
		if err == nil {
			text, err = json.Marshal(out)
		}
		if err != nil {
			res.SetError(errors.New(public(err)))
			return res, nil
		}
		res.StructuredContent = json.RawMessage(text)
		res.Content = []mcp.Content{&mcp.TextContent{Text: string(text)}}
		return res, nil
	})
}

func guarded[In, Out any](ctx context.Context, p domain.Principal, in In, used *fileedit.Used, f toolFunc[In, Out]) (out Out, err error) {
	defer func() {
		if recover() != nil {
			err = domain.Refuse(domain.CodeInternal)
		}
	}()
	return f(ctx, p, in, used)
}

// refused is the refusal of arguments that do not decode: the one a list gave,
// else invalid_input.
func refused(err error) error {
	var refusal *domain.Error
	if errors.As(err, &refusal) {
		return refusal
	}
	return domain.RefuseAt(domain.CodeInvalidInput, "arguments")
}

// decode reads the arguments of a call strictly: a field no tool has is refused.
func decode(raw json.RawMessage, in any) error {
	if len(raw) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(in); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("more than one value")
	}
	return nil
}

// public is the text the caller sees: that of a refusal, else internal.
func public(err error) string {
	var refusal *domain.Error
	if errors.As(err, &refusal) {
		return refusal.Error()
	}
	return string(domain.CodeInternal)
}

// schemaFor infers the schema of T; the types are fixed at build time, so a
// failure is a programming error.
func schemaFor[T any]() *jsonschema.Schema {
	s, err := jsonschema.For[T](&jsonschema.ForOptions{TypeSchemas: map[reflect.Type]*jsonschema.Schema{
		reflect.TypeFor[pathPart](): {Types: []string{"string", "integer"}},
	}})
	if err != nil {
		panic(fmt.Sprintf("schema for %s: %v", reflect.TypeFor[T](), err))
	}
	return s
}
