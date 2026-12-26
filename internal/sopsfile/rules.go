package sopsfile

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/szymonrychu/any-secrets/internal/domain"
)

const (
	// MaxFile is the most bytes of a file, read or written.
	MaxFile = 256 << 10
	// maxDepth is the most levels of maps and lists, the root included.
	maxDepth = 32
	// maxItems is the most YAML nodes, keys included, and comment lines. sops
	// compares the keys of a map with each other, so its time grows with the
	// square of their number, and it keeps and encrypts every comment line.
	maxItems = 5000

	metadataKey = "sops"
	suffix      = "_unencrypted"
)

// parse runs checks 1 and 2 and returns the document node; its one child is the
// root map.
func parse(content []byte) (*yaml.Node, error) {
	if len(content) > MaxFile {
		return nil, domain.Refuse(domain.CodeTooLarge)
	}
	invalid := domain.Refuse(domain.CodeInvalidFile)
	if len(content) == 0 || !utf8.Valid(content) {
		return nil, invalid
	}
	dec := yaml.NewDecoder(bytes.NewReader(content))
	var doc, second yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, invalid
	}
	switch err := dec.Decode(&second); {
	case err == nil:
		return nil, domain.Refuse(domain.CodeSeveralDocuments)
	case !errors.Is(err, io.EOF):
		return nil, invalid
	}
	if items(&doc) > maxItems {
		return nil, domain.Refuse(domain.CodeTooLarge)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode || !plainTree(doc.Content[0], 1) {
		return nil, invalid
	}
	return &doc, nil
}

// items is the number of nodes and comment lines of n.
func items(n *yaml.Node) int {
	count := 1 + len(commentLines(n))
	for _, c := range n.Content {
		count += items(c)
	}
	return count
}

// plainTree reports whether the node holds only what check 2 allows.
func plainTree(n *yaml.Node, depth int) bool {
	if n.Anchor != "" {
		return false
	}
	switch n.Kind {
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!str", "!!int", "!!float", "!!bool", "!!null", "!!timestamp":
			return true
		}
		return false
	case yaml.SequenceNode:
		if depth > maxDepth || n.ShortTag() != "!!seq" {
			return false
		}
		for _, c := range n.Content {
			if !plainTree(c, depth+1) {
				return false
			}
		}
		return true
	case yaml.MappingNode:
		if depth > maxDepth || n.ShortTag() != "!!map" {
			return false
		}
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" || key.Anchor != "" || seen[key.Value] {
				return false
			}
			seen[key.Value] = true
			if !plainTree(n.Content[i+1], depth+1) {
				return false
			}
		}
		return true
	}
	return false
}

// value is the value of the key of a map node, nil if absent. Keys are compared
// exactly.
func value(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func isString(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.ScalarNode && n.ShortTag() == "!!str"
}

// entries are the items of a list of recipients. An absent or null list is
// empty; anything else that is no list is not ok.
func entries(n *yaml.Node) (items []*yaml.Node, ok bool) {
	switch {
	case n == nil, n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null":
		return nil, true
	case n.Kind == yaml.SequenceNode:
		return n.Content, true
	}
	return nil, false
}

// checkBlock is check 3 on the sops block. It returns the data key as encrypted
// for the tenant's age recipient.
func checkBlock(block *yaml.Node, k Keys) (enc string, err error) {
	if block == nil || block.Kind != yaml.MappingNode {
		return "", domain.Refuse(domain.CodeInvalidFile)
	}
	recipients := domain.Refuse(domain.CodeRecipientsRefused)
	rules := domain.Refuse(domain.CodeRulesRefused)

	// sops reads these names ignoring case, so they are compared with an exact
	// list: any other spelling is an unknown key.
	unknown := false
	for i := 0; i+1 < len(block.Content); i += 2 {
		switch block.Content[i].Value {
		case "key_groups", "shamir_threshold":
			return "", recipients
		case "kms", "gcp_kms", "azure_kv", "hc_vault", "hckms":
			if items, ok := entries(block.Content[i+1]); !ok || len(items) > 0 {
				return "", recipients
			}
		case "age", "pgp", "lastmodified", "mac", "version", "unencrypted_suffix":
		default:
			unknown = true
		}
	}
	if s := value(block, "unencrypted_suffix"); unknown || !isString(s) || s.Value != suffix {
		return "", rules
	}

	ages, ok := entries(value(block, "age"))
	if !ok || len(ages) != 1 || ages[0].Kind != yaml.MappingNode {
		return "", recipients
	}
	r, e := value(ages[0], "recipient"), value(ages[0], "enc")
	if !isString(r) || r.Value != k.Identity.Recipient().String() || !isString(e) {
		return "", recipients
	}

	pgps, ok := entries(value(block, "pgp"))
	if !ok {
		return "", recipients
	}
	var got, want []string
	for _, p := range pgps {
		if p.Kind != yaml.MappingNode || !isString(value(p, "fp")) {
			return "", recipients
		}
		got = append(got, value(p, "fp").Value)
	}
	for _, p := range k.PGP {
		want = append(want, p.Fingerprint)
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		return "", recipients
	}
	return e.Value, nil
}

// hasSuffixKey reports whether a map key outside the sops block ends in the
// suffix of values that stay unencrypted.
func hasSuffixKey(n *yaml.Node, root bool) bool {
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			key := n.Content[i].Value
			if root && key == metadataKey {
				continue
			}
			if strings.HasSuffix(key, suffix) || hasSuffixKey(n.Content[i+1], false) {
				return true
			}
		}
		return false
	}
	return slices.ContainsFunc(n.Content, func(c *yaml.Node) bool { return hasSuffixKey(c, false) })
}
