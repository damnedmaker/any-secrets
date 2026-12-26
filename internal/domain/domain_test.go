package domain_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/szymonrychu/any-secrets/internal/domain"
)

func TestCodeOfAndStatus(t *testing.T) {
	for _, tc := range []struct {
		err    error
		code   domain.Code
		status int
	}{
		{fmt.Errorf("wrapped: %w", domain.Refuse(domain.CodeNotFound)), domain.CodeNotFound, 404},
		{domain.RefuseAt(domain.CodeBadPath, "edits[1]"), domain.CodeBadPath, 422},
		{errors.New("disk full"), domain.CodeInternal, 500},
	} {
		if got := domain.CodeOf(tc.err); got != tc.code || got.Status() != tc.status {
			t.Errorf("CodeOf(%v) = %q status %d, want %q %d", tc.err, got, got.Status(), tc.code, tc.status)
		}
	}
	if got := domain.CodeOf(nil); got != "" {
		t.Errorf("CodeOf(nil) = %q", got)
	}
	if got := domain.RefuseAt(domain.CodeBadPath, "edits[1]").Error(); got != "bad_path: edits[1]" {
		t.Errorf("Error() = %q", got)
	}
}

func TestValidNameAndDescription(t *testing.T) {
	for name, want := range map[string]bool{"demo-database_1.x": true, strings.Repeat("a", 128): true, "": false, strings.Repeat("a", 129): false, "a/b": false, "a b": false, "a\n": false} {
		if got := domain.ValidName(name); got != want {
			t.Errorf("ValidName(%q) = %v", name, got)
		}
	}
	for text, want := range map[string]bool{"": true, strings.Repeat("é", 300): true, strings.Repeat("é", 301): false, "two\nlines": false, "tab\there": false, "a\u2028b": false, "a\u2029b": false, "a\u202eb": false, "a\U000e0041": false} {
		if got := domain.ValidDescription(text); got != want {
			t.Errorf("ValidDescription(%q) = %v", text, got)
		}
	}
}
