package fileedit

import "regexp"

// placeholder is a key name in braces; all other braces are text.
var placeholder = regexp.MustCompile(`\{([A-Za-z0-9_.-]+)\}`)

// keysOf are the keys a pattern names.
func keysOf(pattern string) []string {
	var keys []string
	for _, m := range placeholder.FindAllStringSubmatch(pattern, -1) {
		keys = append(keys, m[1])
	}
	return keys
}

// fill puts the values into the pattern in one pass, so a value that looks like
// a placeholder stays as it is. ok is false when the result would be longer than
// limit: it is measured before it is built.
func fill(pattern string, values map[string]string, limit int) (string, bool) {
	size := len(pattern)
	for _, key := range keysOf(pattern) {
		if size += len(values[key]); size > limit {
			return "", false
		}
	}
	return placeholder.ReplaceAllStringFunc(pattern, func(m string) string { return values[m[1:len(m)-1]] }), true
}
