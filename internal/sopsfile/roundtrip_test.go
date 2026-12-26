package sopsfile

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const rich = `# head of the file
first: text # on the line
nested:
    # head in a map
    number: 42
    ratio: 1.5
    on: true
    day: 2030-05-06
    none: ""
    null_value: null
    # foot of the map
list:
    # head in a list
    - one # on an item
    - two
    # foot of the list
maps:
    - name: a
      # inside an item
      port: 80
noMap: {}
noList: []
quoted: "not # a comment"
single: 'it''s # not one' # after a string
block: |
    # nor this
    text
# foot of the file
`

func TestRoundTrip(t *testing.T) {
	k := newKit(t)
	values := []string{
		".first=string:text", ".nested.number=int:42", ".nested.ratio=float64:1.5", ".nested.on=bool:true",
		".nested.day=time:2030-05-06T00:00:00Z", ".nested.none=string:", ".nested.null_value=<nil>:<nil>",
		".list.0=string:one", ".list.1=string:two", ".maps.0.name=string:a", ".maps.0.port=int:80",
		".noMap={}", ".noList=[]", ".quoted=string:not # a comment", ".single=string:it's # not one",
		".block=string:# nor this\ntext\n",
	}
	comments := []string{
		"# head of the file", "# on the line", ".nested# head in a map", ".nested# foot of the map",
		".list# head in a list", ".list# on an item", ".list# foot of the list", ".maps.0# inside an item",
		"# foot of the file", "# after a string",
	}
	slices.Sort(comments)
	check := func(t *testing.T, s Sealed, values []string) {
		t.Helper()
		if s.LostComments != 0 {
			t.Errorf("%d comments reported lost", s.LostComments)
		}
		got, gotComments := k.read(t, s.Content)
		want := slices.Clone(values)
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("values %q, want %q", got, want)
		}
		if !slices.Equal(gotComments, comments) {
			t.Errorf("comments %q, want %q", gotComments, comments)
		}
		if bytes.Contains(s.Content, []byte("head in")) {
			t.Error("a comment is readable")
		}
		doc := parseNode(t, s.Content)
		r, err := age.Decrypt(armor.NewReader(strings.NewReader(at(doc, "sops", "age", 0, "enc").Value)), k.keys.Identity)
		must(t, err)
		byAge, err := io.ReadAll(r)
		must(t, err)
		if !bytes.Equal(byAge, s.DataKey) {
			t.Error("the age identity does not open the data key")
		}
		if !bytes.Equal(pgpOpen(t, at(doc, "sops", "pgp", 0, "enc").Value, k.private), s.DataKey) {
			t.Error("the PGP key does not open the data key")
		}
	}

	loaded := spec{data: rich, dataKey: random(t, 32), recipients: []string{k.keys.Identity.Recipient().String()}, wrapTo: k.keys.Identity.Recipient(), pgp: []string{k.keys.PGP[0].Fingerprint}}.build(t)
	for name, start := range map[string]func(t *testing.T) []byte{
		"a file made by sops": func(*testing.T) []byte { return loaded },
		"a skeleton":          func(t *testing.T) []byte { return k.skeleton(t, rich).Content },
	} {
		t.Run(name, func(t *testing.T) {
			first := k.edit(t, start(t), Edit{Path: []any{"added"}, Value: "1"})
			check(t, first, append(slices.Clone(values), ".added=string:1"))
			second := k.edit(t, first.Content, Edit{Path: []any{"added"}, Value: "2"})
			check(t, second, append(slices.Clone(values), ".added=string:2"))
		})
	}

	// Writing YAML moves this comment from the map into the list above it, and
	// its ciphertext is bound to where it was encrypted.
	t.Run("a comment that moves", func(t *testing.T) {
		sealed := k.skeleton(t, "deep:\n    inner:\n        - []\n    # after\n")
		_, got := k.read(t, sealed.Content)
		if want := []string{".deep.inner# after"}; !slices.Equal(got, want) {
			t.Errorf("comments %q, want %q", got, want)
		}
	})

	// Comments that sops does not write, or does not read, are counted.
	t.Run("lost comments", func(t *testing.T) {
		for plain, want := range map[string]int{
			"a: {} # gone\n": 1,
			"k0:\n  k0:\n    # kept\n# dropped\n    - {}\n": 1,
		} {
			sealed := k.skeleton(t, plain)
			if sealed.LostComments != want {
				t.Errorf("%q: %d comments lost, want %d", plain, sealed.LostComments, want)
			}
		}
	})
}
