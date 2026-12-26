package sopsfile

import (
	"slices"
	"testing"

	"github.com/szymonrychu/any-secrets/internal/domain"
)

const editable = "text: t\nnothing: null\nempty:\nlist:\n    # first\n    - zero\n    - one\nm:\n    k: v\n"

func TestEdits(t *testing.T) {
	k := newKit(t)
	base := k.skeleton(t, editable).Content
	for _, tc := range []struct {
		name         string
		edit         Edit
		gone, wanted []string
	}{
		{"set", Edit{Path: []any{"text"}, Value: "new"}, []string{".text=string:t"}, []string{".text=string:new"}},
		{"add with missing maps", Edit{Path: []any{"x", "y", "z"}, Value: "new"}, nil, []string{".x.y.z=string:new"}},
		{"through a null", Edit{Path: []any{"empty", "password"}, Value: "new"}, []string{".empty=<nil>:<nil>"}, []string{".empty.password=string:new"}},
		{"list index behind a comment", Edit{Path: []any{"list", 0}, Value: "new"}, []string{".list.0=string:zero"}, []string{".list.0=string:new"}},
		{"remove", Edit{Remove: true, Path: []any{"m"}}, []string{".m.k=string:v"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, _ := k.read(t, base)
			want := slices.DeleteFunc(before, func(v string) bool { return slices.Contains(tc.gone, v) })
			want = append(want, tc.wanted...)
			got, _ := k.read(t, k.edit(t, base, tc.edit).Content)
			slices.Sort(want)
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
}

func TestBadPaths(t *testing.T) {
	k := newKit(t)
	base := k.skeleton(t, editable).Content
	for name, edit := range map[string]Edit{
		"through text":              {Path: []any{"text", "x"}},
		"index at the end":          {Path: []any{"list", 2}},
		"index into a missing list": {Path: []any{"absent", 0}},
		"set on a map":              {Path: []any{"m"}},
		"sops first":                {Path: []any{"sops", "mac"}},
		"remove what is not there":  {Remove: true, Path: []any{"absent"}},
		"a key left unencrypted":    {Path: []any{"note_unencrypted"}},
	} {
		t.Run(name, func(t *testing.T) {
			err := k.open(t, base).Apply([]Edit{{Path: []any{"text"}, Value: "ok"}, edit})
			wantCode(t, err, domain.CodeBadPath)
			if err.Error() != "bad_path: edits[1]" {
				t.Fatalf("error text %q", err.Error())
			}
		})
	}
}

func TestOldValuesGetNewNonces(t *testing.T) {
	k := newKit(t)
	base := k.skeleton(t, editable).Content
	after := k.edit(t, base, Edit{Path: []any{"text"}, Value: "t"}).Content
	if at(parseNode(t, base), "text").Value == at(parseNode(t, after), "text").Value {
		t.Fatal("the ciphertext is the same")
	}
}
