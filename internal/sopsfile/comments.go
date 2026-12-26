package sopsfile

import (
	"strings"

	"github.com/getsops/sops/v3"
	"go.yaml.in/yaml/v3"
)

// commentLines are the lines of the comments on n itself that are not empty.
func commentLines(n *yaml.Node) (lines []string) {
	for _, comment := range []string{n.HeadComment, n.LineComment, n.FootComment} {
		for line := range strings.SplitSeq(comment, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				lines = append(lines, line)
			}
		}
	}
	return lines
}

// encryptedComment reports whether v is the ciphertext of a comment, which is how
// an encrypted file holds the comments of a list.
func encryptedComment(v string) bool {
	m := encrypted.FindStringSubmatch(v)
	return m != nil && m[1] == "comment"
}

// sourceComments is the number of comments of a file, counted in its text: the
// YAML library itself drops some. doc is the parsed content.
func sourceComments(content []byte, doc *yaml.Node) int {
	lines := strings.Split(string(content), "\n")
	text := make([][]rune, len(lines))
	for i, l := range lines {
		text[i] = []rune(l)
	}
	listed := hideStrings(text, doc)
	for _, line := range text {
		for i, r := range line {
			if r == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				listed++
				break
			}
		}
	}
	return listed
}

// hideStrings blanks the quoted and block strings below n, which may hold a "#"
// that starts no comment. It returns how many list items are encrypted comments.
func hideStrings(text [][]rune, n *yaml.Node) (listed int) {
	for _, c := range n.Content {
		if n.Kind == yaml.SequenceNode && encryptedComment(c.Value) {
			listed++
		}
		listed += hideStrings(text, c)
	}
	if n.Kind != yaml.ScalarNode || n.Line < 1 || n.Line > len(text) {
		return listed
	}
	switch {
	case n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0:
		hideQuoted(text, n.Line-1, n.Column-1)
	case n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		// The block is every following line that is indented as far as its first.
		indent := 0
		for _, line := range text[n.Line:] {
			spaces := len(line) - len([]rune(strings.TrimLeft(string(line), " ")))
			if spaces == len(line) {
				continue
			}
			if indent == 0 {
				indent = spaces
			}
			if spaces < indent || indent == 0 || n.Value == "" {
				break
			}
			clear(line)
		}
	}
	return listed
}

// hideQuoted blanks the quoted string that starts at or after this place.
func hideQuoted(text [][]rune, line, column int) {
	var quote rune
	for ; line < len(text); line, column = line+1, 0 {
		for i := column; i < len(text[line]); i++ {
			r := text[line][i]
			if quote == 0 {
				if r == '"' || r == '\'' {
					quote, text[line][i] = r, 0
				}
				continue
			}
			text[line][i] = 0
			switch {
			case r == '\\' && quote == '"', r == '\'' && quote == '\'' && i+1 < len(text[line]) && text[line][i+1] == '\'':
				if i+1 < len(text[line]) {
					i++
					text[line][i] = 0
				}
			case r == quote:
				return
			}
		}
	}
}

// treeComments is the number of comments of a tree.
func treeComments(tree sops.TreeBranch) int {
	count := 0
	leaves(tree, nil, true, func(kind string, _ []string, v any) {
		if s, ok := v.(string); kind == kindComment || ok && encryptedComment(s) {
			count++
		}
	})
	return count
}
