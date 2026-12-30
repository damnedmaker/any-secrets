// Package audit writes the one log line of every call and upload.
package audit

import (
	"errors"
	"fmt"
	"log/slog"

	"github.com/damnedmaker/any-secrets/internal/domain"
	"github.com/damnedmaker/any-secrets/internal/fileedit"
)

// Log writes the line of e, and beside it an internal error. Neither holds a
// value, file content or a link token.
func Log(log *slog.Logger, e fileedit.Entry) {
	code := domain.CodeOf(e.Err)
	result := string(code)
	if code == "" {
		result = "ok"
	}
	attrs := []any{"tool", e.Tool}
	// Nobody is known for an upload with an unknown link.
	if e.Tenant != "" {
		attrs = append(attrs, "by", e.By, "sub", e.Sub, "tenant", string(e.Tenant),
			"secrets", e.Used.Secrets, "paths", e.Used.Paths)
	}
	attrs = append(attrs, "link", e.Link, "result", result)
	if e.Used.LostComments > 0 {
		attrs = append(attrs, "lost_comments", e.Used.LostComments)
	}
	log.Info("audit", attrs...)
	if code == domain.CodeInternal {
		log.Error("internal error", "tool", e.Tool, "type", errorType(e.Err))
	}
}

// Refused writes the line of a valid login that was refused for its tenant, so
// that no tool was reached. p.TenantID is the refused tenant, or empty.
func Refused(log *slog.Logger, p domain.Principal) {
	attrs := []any{"tool", "mcp", "by", p.By(), "sub", p.Subject}
	if p.TenantID != "" {
		attrs = append(attrs, "tenant", string(p.TenantID))
	}
	log.Info("audit", append(attrs, "link", false, "result", string(domain.CodeForbidden))...)
}

// errorType is all that is said about an internal error: the text of a library
// error can quote what it worked on. fileedit has already reduced its errors to
// a refusal and the type.
func errorType(err error) string {
	var refusal *domain.Error
	if errors.As(err, &refusal) {
		return err.Error()
	}
	for next := errors.Unwrap(err); next != nil; next = errors.Unwrap(err) {
		err = next
	}
	return fmt.Sprintf("%T", err)
}
