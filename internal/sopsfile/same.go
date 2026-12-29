package sopsfile

import "crypto/subtle"

// SameContent reports whether two decrypted files hold the same places, types
// and values; comments do not count. It is false unless both are decrypted.
func (f *File) SameContent(g *File) bool {
	return f.plain && g.plain && subtle.ConstantTimeCompare(content(f.tree.Branches[0]), content(g.tree.Branches[0])) == 1
}
