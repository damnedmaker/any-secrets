// Package api is the HTTP front end: the MCP mounts behind their login with
// health and readiness, the file upload mount on a listener of its own, and
// the server lifecycle. It depends on domain and version only.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/szymonrychu/any-secrets/internal/domain"
	"github.com/szymonrychu/any-secrets/internal/version"
)

// Authenticator derives the principal of a request: a *domain.Unauthenticated
// gives 401, a refusal the status of its code. A refusal may come with the
// principal it refuses, which is then logged.
type Authenticator func(r *http.Request) (domain.Principal, error)

// readTimeout bounds the reading of one request, also of one without a login,
// whose body is read before it is refused. It is also the idle limit. The
// upload handler sets its own deadline.
const readTimeout = 30 * time.Second

// writeTimeout bounds one request from its headers to the end of its answer: a
// slow body and then the work. A client that does not read its answer would
// otherwise hold its place among the requests worked on for ever.
const writeTimeout = 60 * time.Second

// grace is how long Serve waits for in-flight requests on shutdown.
const grace = 10 * time.Second

// MCPPath is where the MCP streamable HTTP endpoint is mounted.
const MCPPath = "/mcp"

// metadataPath is where the protected resource metadata is served.
const metadataPath = "/.well-known/oauth-protected-resource"

// Options configure New.
type Options struct {
	// Auth derives the principal; required with MCP. When set, "GET
	// /api/v1/version" is served behind it.
	Auth Authenticator
	// Resource, when set, is served as RFC 9728 protected resource metadata
	// and named in the WWW-Authenticate header of every 401.
	Resource *ProtectedResource
	// MCP, when set, is mounted at MCPPath and TenantMCPPath behind Auth; it
	// reads the caller with PrincipalFrom.
	MCP http.Handler
	// Files, when set, is mounted at "POST /files/{token}" without Auth: the
	// link is the login. Such a path must never reach a log line. It is the only
	// route of LinksHandler and is not part of Handler.
	Files http.Handler
	// Ready, when set, is the readiness probe of the store.
	Ready func(ctx context.Context) error
	Log   *slog.Logger
	// ReadTimeout replaces readTimeout.
	ReadTimeout time.Duration
	// WriteTimeout replaces writeTimeout.
	WriteTimeout time.Duration
	// Forbidden, when set, is told of a valid login refused for its tenant:
	// TenantID is the refused one if it can be a tenant's name, else empty.
	Forbidden func(p domain.Principal)
}

// ProtectedResource is the RFC 9728 metadata of this resource server.
// any-secrets is never an authorization server: it only points at the issuer.
type ProtectedResource struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ScopesSupported        []string `json:"scopes_supported"`
	path                   string
}

// Scopes is the space-separated scope set clients are told to request.
const Scopes = "openid profile"

// NewProtectedResource describes the resource at publicURL (a trailing slash
// is dropped) whose tokens issuer signs, presented in the Authorization header.
func NewProtectedResource(publicURL, issuer string) *ProtectedResource {
	return &ProtectedResource{Resource: strings.TrimSuffix(publicURL, "/"),
		AuthorizationServers: []string{issuer}, BearerMethodsSupported: []string{"header"}, ScopesSupported: strings.Fields(Scopes)}
}

// ChallengeFor is the WWW-Authenticate value of a 401 to r: the metadata
// document and the scopes to request. When r carried a bearer token that was
// refused it adds error="invalid_token" (RFC 6750), which tells the client to
// refresh its token and not to start a new login.
func (p *ProtectedResource) ChallengeFor(r *http.Request) string {
	c := `Bearer resource_metadata="` + p.MetadataURL() + `", scope="` + Scopes + `"`
	if scheme, _, ok := strings.Cut(r.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "Bearer") {
		c = strings.Replace(c, "Bearer ", `Bearer error="invalid_token", `, 1)
	}
	return c
}

// MetadataURL is the absolute URL of the metadata document, as named in the
// WWW-Authenticate header of a 401. For a path resource (ForPath) it is the
// RFC 9728 path-suffixed URL.
func (p *ProtectedResource) MetadataURL() string {
	return strings.TrimSuffix(p.Resource, p.path) + metadataPath + p.path
}

// ForPath describes the resource at path under p, as MCP clients require the
// metadata resource to equal the endpoint URL they were given.
func (p *ProtectedResource) ForPath(path string) *ProtectedResource {
	return &ProtectedResource{Resource: p.Resource + path, AuthorizationServers: p.AuthorizationServers,
		BearerMethodsSupported: p.BearerMethodsSupported, ScopesSupported: p.ScopesSupported, path: path}
}

// Server is the HTTP server of one any-secrets instance.
type Server struct {
	o        Options
	mux      *http.ServeMux
	links    *http.ServeMux
	draining atomic.Bool
}

// New builds the server and registers its routes.
func New(o Options) *Server {
	if o.ReadTimeout == 0 {
		o.ReadTimeout = readTimeout
	}
	if o.WriteTimeout == 0 {
		o.WriteTimeout = writeTimeout
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	s := &Server{o: o, mux: http.NewServeMux(), links: http.NewServeMux()}
	s.mux.HandleFunc("GET /healthz", s.healthz)
	s.mux.HandleFunc("GET /readyz", s.readyz)
	if o.Resource != nil {
		s.mux.HandleFunc("GET "+metadataPath, func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, o.Resource)
		})
	}
	if o.Auth != nil {
		s.mux.Handle("GET /api/v1/version", s.authenticated(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]string{"version": version.Version})
		}), o.Resource))
	}
	if o.MCP != nil {
		var res *ProtectedResource
		if o.Resource != nil {
			res = o.Resource.ForPath(MCPPath)
			s.mux.HandleFunc("GET "+metadataPath+MCPPath, func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, res) })
		}
		s.mux.Handle(MCPPath, s.authenticated(o.MCP, res))
		s.mountTenantMCP()
	}
	if o.Files != nil {
		s.links.Handle("POST /files/{token}", o.Files)
	}
	return s
}

type principalKey struct{}

// PrincipalFrom returns the principal authenticated handlers (Options.MCP)
// run as; ok is false outside one.
func PrincipalFrom(ctx context.Context) (p domain.Principal, ok bool) {
	p, ok = ctx.Value(principalKey{}).(domain.Principal)
	return p, ok
}

// authenticated runs h with the request's principal in its context, or fails
// the request, a 401 naming the metadata of res.
func (s *Server) authenticated(h http.Handler, res *ProtectedResource) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, err := s.o.Auth(r)
		if err != nil {
			s.fail(w, r, p, err, res)
			return
		}
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	})
}

type errorBody struct {
	Error string `json:"error"`
}

// fail answers a refused request of p (zero when unknown). The client learns a
// fixed code only.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, p domain.Principal, err error, res *ProtectedResource) {
	var u *domain.Unauthenticated
	if errors.As(err, &u) {
		if res != nil {
			w.Header().Set("WWW-Authenticate", res.ChallengeFor(r))
		}
		// Routine (every expired token): Debug, and only the reason category.
		s.o.Log.Debug("request unauthenticated", "reason", u.Reason)
		writeJSON(w, http.StatusUnauthorized, errorBody{"unauthenticated"})
		return
	}
	code := domain.CodeOf(err)
	if code == domain.CodeForbidden && p.Subject != "" && s.o.Forbidden != nil {
		p.TenantID = ""
		if t := r.Header.Get(domain.TenantHeader); domain.ValidTenant(t) {
			p.TenantID = domain.TenantID(t)
		}
		s.o.Forbidden(p)
	}
	if code == domain.CodeInternal {
		s.o.Log.Error("request failed", "by", p.By(), "error", err)
	} else {
		s.o.Log.Info("request rejected", "by", p.By(), "code", code)
	}
	writeJSON(w, code.Status(), errorBody{string(code)})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Handler is the root handler of everything but the upload links.
func (s *Server) Handler() http.Handler { return s.mux }

// LinksHandler serves the upload links and nothing else: its address may be
// open to anyone.
func (s *Server) LinksHandler() http.Handler { return s.links }

type status struct {
	Status string `json:"status"`
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, status{"ok"})
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	if s.draining.Load() {
		writeJSON(w, http.StatusServiceUnavailable, status{"shutting down"})
		return
	}
	if s.o.Ready != nil {
		if err := s.o.Ready(r.Context()); err != nil {
			s.o.Log.Error("readiness check failed", "error", err)
			writeJSON(w, http.StatusServiceUnavailable, status{"store unavailable"})
			return
		}
	}
	writeJSON(w, http.StatusOK, status{"ready"})
}

// Serve serves Handler on ln and LinksHandler on links, with the same limits,
// until ctx is done or one of them fails. It then fails readiness and shuts both
// down gracefully: in-flight requests get grace to finish. It returns nil after
// a clean shutdown.
func (s *Server) Serve(ctx context.Context, ln, links net.Listener) error {
	srv, lsrv := s.server(s.mux), s.server(s.links)
	done := make(chan error, 2)
	go func() { done <- srv.Serve(ln) }()
	go func() { done <- lsrv.Serve(links) }()
	var err error
	running := 2
	select {
	case err = <-done:
		running--
	case <-ctx.Done():
	}
	s.draining.Store(true)
	sctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	// At once, so that neither takes new requests while the other drains.
	lerr := make(chan error, 1)
	go func() { lerr <- lsrv.Shutdown(sctx) }()
	err = errors.Join(err, srv.Shutdown(sctx), <-lerr)
	for range running {
		if serr := <-done; !errors.Is(serr, http.ErrServerClosed) {
			err = errors.Join(err, serr)
		}
	}
	return err
}

func (s *Server) server(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: s.o.ReadTimeout, WriteTimeout: s.o.WriteTimeout}
}
