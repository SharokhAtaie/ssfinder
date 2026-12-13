package analysis

import (
	"sort"
	"strings"
	"unicode/utf8"
)

// DefaultContext is the number of code bytes kept on each side of a match when
// its line is too long to be shown whole (typically a minified file).
const DefaultContext = 60

// maxTokenWiden bounds how far a cut may move to avoid splitting an
// identifier: minified lines can hold very long identifier-like runs, and
// following one to its end would grow the snippet without bound.
const maxTokenWiden = 16

// maxSnippet caps the size of a snippet on lines with huge matches.
const maxSnippet = 400

// lineIndex records where every line of the input starts so that byte offsets
// can be resolved to line/column without rescanning the input for each match.
type lineIndex struct {
	code   string
	starts []int // starts[i] is the byte offset at which line i+1 begins
}

func newLineIndex(code string) *lineIndex {
	starts := make([]int, 0, strings.Count(code, "\n")+1)
	starts = append(starts, 0)
	for i := 0; ; {
		j := strings.IndexByte(code[i:], '\n')
		if j < 0 {
			break
		}
		i += j + 1
		starts = append(starts, i)
	}
	return &lineIndex{code: code, starts: starts}
}

// locate returns the 1-based line number and byte column of offset, together
// with the [start,end) bounds of that line (newline and CR excluded).
func (li *lineIndex) locate(offset int) (line, start, end, col int) {
	if offset < 0 {
		offset = 0
	}
	if offset > len(li.code) {
		offset = len(li.code)
	}
	// idx = index of the line that contains offset: the number of line starts
	// at or before offset, minus one.
	idx := sort.Search(len(li.starts), func(i int) bool { return li.starts[i] > offset }) - 1
	start = li.starts[idx]
	end = len(li.code)
	if idx+1 < len(li.starts) {
		end = li.starts[idx+1] - 1
	}
	if end > start && li.code[end-1] == '\r' {
		end--
	}
	return idx + 1, start, end, offset - start + 1
}

// lineNumber returns 1-based line number for the given byte offset in code.
func lineNumber(code string, offset int) int {
	if offset <= 0 {
		return 1
	}
	if offset > len(code) {
		offset = len(code)
	}
	return 1 + strings.Count(code[:offset], "\n")
}

// isWord reports whether b may be part of an identifier. Bytes of multi-byte
// runes count as word bytes so that snippets never split a character.
func isWord(b byte) bool {
	return b == '_' || b == '$' || b >= utf8.RuneSelf ||
		b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// extractSnippet returns the code around line[start:end]. Short lines are
// returned whole; long ones are cut to context bytes on each side of the match,
// widened a little so that no identifier is split, and marked with "…" where
// cut. context is at least 1; the result never exceeds maxSnippet bytes.
func extractSnippet(line string, start, end, context int) string {
	if start > end {
		start, end = end, start
	}
	if context < 1 {
		context = 1
	}
	if len(line) <= end-start+2*context && len(line) <= maxSnippet {
		return strings.TrimSpace(line)
	}
	a, b := start-context, end+context
	if a < 0 {
		a = 0
	}
	if b > len(line) {
		b = len(line)
	}
	for w, i := 0, a; i > 0 && w < maxTokenWiden && isWord(line[i]) && isWord(line[i-1]); i-- {
		a--
		w++
	}
	for w, j := 0, b; j < len(line) && w < maxTokenWiden && isWord(line[j-1]) && isWord(line[j]); j++ {
		b++
		w++
	}
	snippet := strings.TrimSpace(line[a:b])
	if a > 0 {
		snippet = "…" + snippet
	}
	if b < len(line) {
		snippet += "…"
	}
	// A single match can itself span kilobytes (for example $x(...a...)), so
	// elide the middle rather than return a snippet as long as the line.
	const head, tail = 150, 100
	if len(snippet) > maxSnippet && len(snippet) > head+tail+3 {
		snippet = snippet[:head] + "…" + snippet[len(snippet)-tail:]
	}
	return snippet
}
