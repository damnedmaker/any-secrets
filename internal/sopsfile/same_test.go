package sopsfile

import "testing"

func TestSameContent(t *testing.T) {
	k := newKit(t)
	open := func(plain string) *File {
		f := k.open(t, k.skeleton(t, plain).Content)
		must(t, f.Decrypt())
		return f
	}
	base := open("a: one\nb: two\n")
	for _, c := range []struct {
		name, plain string
		same        bool
	}{
		{"encrypted again, with a comment", "# note\na: one\nb: two\n", true},
		{"other value", "a: one\nb: three\n", false},
		{"other type", "a: one\nb: 2\n", false},
		{"missing key", "a: one\n", false},
	} {
		if got := base.SameContent(open(c.plain)); got != c.same {
			t.Errorf("%s: SameContent = %v", c.name, got)
		}
	}
}
