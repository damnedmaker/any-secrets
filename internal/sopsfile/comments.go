package sopsfile

import (
	"slices"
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

// lineEnds turns everything YAML ends a line at into "\n", so that lines are
// numbered as in the parsed nodes.
var lineEnds = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n")

// sourceComments is the number of comments of a file, counted in its text: the
// YAML library itself drops some. doc is the parsed content.
func sourceComments(content []byte, doc *yaml.Node) int {
	lines := strings.Split(lineEnds.Replace(string(content)), "\n")
	text := make([][]rune, len(lines))
	for i, l := range lines {
		text[i] = []rune(l)
	}
	var scalars []*yaml.Node
	var starts []int
	listed := 0
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		starts = append(starts, n.Line)
		if n.Kind == yaml.ScalarNode {
			scalars = append(scalars, n)
		}
		for _, c := range n.Content {
			if n.Kind == yaml.SequenceNode && encryptedComment(c.Value) {
				listed++
			}
			walk(c)
		}
	}
	walk(doc)
	slices.Sort(starts)
	for _, n := range scalars {
		// A string ends before the next node starts, or on that line for a quoted
		// one. So no line is read for more than one block.
		end := len(text)
		if i, _ := slices.BinarySearch(starts, n.Line+1); i < len(starts) {
			end = min(end, starts[i])
		}
		hideString(text, n, end)
	}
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

// hideString blanks a quoted or block string, which may hold a "#" that starts no
// comment. end is the line of the next node, counted from 1.
func hideString(text [][]rune, n *yaml.Node, end int) {
	if n.Line < 1 || n.Line > end {
		return
	}
	switch {
	case n.Style&(yaml.SingleQuotedStyle|yaml.DoubleQuotedStyle) != 0:
		hideQuoted(text[:end], n.Line-1, n.Column-1)
	case n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 && n.Value != "":
		// The block is every following line that is indented as far as its first.
		indent := 0
		for _, line := range text[n.Line:end] {
			spaces := 0
			for spaces < len(line) && line[spaces] == ' ' {
				spaces++
			}
			if spaces == len(line) {
				continue
			}
			if indent == 0 {
				indent = spaces
			}
			if spaces < indent || indent == 0 {
				break
			}
			clear(line)
		}
	}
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
