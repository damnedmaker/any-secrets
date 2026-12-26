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

// ValidDescription reports whether s is at most 300 characters and holds no
// control characters.
func ValidDescription(s string) bool {
	return utf8.RuneCountInString(s) <= maxDescription && strings.IndexFunc(s, unicode.IsControl) < 0
}
