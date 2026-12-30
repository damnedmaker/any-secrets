package sopsfile

import (
	"fmt"
	"slices"
	"strings"

	"github.com/getsops/sops/v3"

	"github.com/damnedmaker/any-secrets/internal/domain"
)

// maxParts is the most parts of a path.
const maxParts = maxDepth

// Edit sets the value at a path, or removes what is there.
type Edit struct {
	Remove bool
	// Path holds string keys and int list indexes.
	Path  []any
	Value string
}

// CheckPath refuses a path that no file can be edited at.
func CheckPath(path []any) error {
	bad := domain.Refuse(domain.CodeBadPath)
	if len(path) == 0 || len(path) > maxParts {
		return bad
	}
	if first, ok := path[0].(string); !ok || first == metadataKey {
		return bad
	}
	for _, part := range path {
		switch part := part.(type) {
		case string:
			if part == "" || strings.HasSuffix(part, suffix) {
				return bad
			}
		case int:
			if part < 0 {
				return bad
			}
		default:
			return bad
		}
	}
	return nil
}

// Apply runs the edits, in order, on the decrypted tree. After an error the file
// is not to be used.
func (f *File) Apply(edits []Edit) (err error) {
	code := domain.CodeInternal
	defer guard(&err, &code)

	if !f.plain {
		return domain.Refuse(code)
	}
	for i, e := range edits {
		var root any
		ok := CheckPath(e.Path) == nil
		if ok {
			root, ok = apply(f.tree.Branches[0], e.Path, e)
		}
		if !ok {
			return domain.RefuseAt(domain.CodeBadPath, fmt.Sprintf("edits[%d]", i))
		}
		f.tree.Branches[0] = root.(sops.TreeBranch)
	}
	return nil
}

func isContainer(v any) bool {
	switch v.(type) {
	case sops.TreeBranch, []any:
		return true
	}
	return false
}

// apply runs the edit below node and returns what replaces node.
func apply(node any, path []any, e Edit) (any, bool) {
	switch node := node.(type) {
	case sops.TreeBranch:
		key, ok := path[0].(string)
		if !ok {
			return nil, false
		}
		i := slices.IndexFunc(node, func(item sops.TreeItem) bool { return item.Key == key })
		if i < 0 {
			if e.Remove {
				return nil, false
			}
			var child any = e.Value
			if len(path) > 1 {
				if child, ok = apply(nil, path[1:], e); !ok {
					return nil, false
				}
			}
			return append(node, sops.TreeItem{Key: key, Value: child}), true
		}
		if len(path) == 1 && e.Remove {
			return slices.Delete(node, i, i+1), true
		}
		child, ok := change(node[i].Value, path[1:], e)
		if !ok {
			return nil, false
		}
		node[i].Value = child
		return node, true
	case []any:
		index, ok := path[0].(int)
		if !ok {
			return nil, false
		}
		i := itemAt(node, index)
		if i < 0 {
			return nil, false
		}
		if len(path) == 1 && e.Remove {
			return slices.Delete(node, i, i+1), true
		}
		child, ok := change(node[i], path[1:], e)
		if !ok {
			return nil, false
		}
		node[i] = child
		return node, true
	case nil:
		// A missing map, or a null, on the way becomes a map.
		if _, ok := path[0].(string); !ok || e.Remove {
			return nil, false
		}
		return apply(sops.TreeBranch{}, path, e)
	}
	return nil, false
}

// change edits an existing entry: it sets the entry itself at the end of the
// path, and steps into it before that.
func change(old any, rest []any, e Edit) (any, bool) {
	if len(rest) > 0 {
		return apply(old, rest, e)
	}
	if isContainer(old) {
		return nil, false
	}
	return e.Value, true
}

// itemAt is the place in the list of the item with this index, comments not
// counted, or -1.
func itemAt(list []any, index int) int {
	for i, item := range list {
		if _, ok := item.(sops.Comment); ok {
			continue
		}
		if index == 0 {
			return i
		}
		index--
	}
	return -1
}
