package domain

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxDescription is the most characters of a description.
const maxDescription = 300

var nameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// ValidName reports whether s may name a secret or a key.
func ValidName(s string) bool { return nameRe.MatchString(s) }

// TenantName is the form of a tenant's name.
var TenantName = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// ValidTenant reports whether s may name a tenant.
func ValidTenant(s string) bool { return TenantName.MatchString(s) }

// ValidDescription reports whether s is at most 300 characters and holds no
// control or format characters and no line or paragraph separator, which would
// break the line or hide text.
func ValidDescription(s string) bool {
	return utf8.RuneCountInString(s) <= maxDescription && strings.IndexFunc(s, hidden) < 0
}

func hidden(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}
