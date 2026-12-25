package analysis

import (
	"regexp/syntax"
	"strings"
	"testing"
)

// sinkNames returns the sink rule names of a result.
func sinkNames(r *Result) []string {
	out := []string{}
	for _, s := range r.Sinks {
		out = append(out, s.Name)
	}
	return out
}

// names returns the rule names of a result, sources first then sinks.
func names(r *Result) []string {
	out := []string{}
	for _, s := range r.Sources {
		out = append(out, s.Name)
	}
	for _, s := range r.Sinks {
		out = append(out, s.Name)
	}
	return out
}

func TestFindSources(t *testing.T) {
	tests := []struct {
		name     string
		code     string
		expected []string
	}{
		{
			name:     "URLSearchParams",
			code:     "const params = new URLSearchParams(window.location.search);",
			expected: []string{"URLSearchParams", "location.search"},
		},
		{
			name:     "storage is not a source",
			code:     "const data = localStorage.getItem('key');",
			expected: []string{},
		},
		{
			name:     "postMessage listener",
			code:     "window.addEventListener('message', handler);",
			expected: []string{"postMessage listener"},
		},
		{
			name:     "other event listeners are ignored",
			code:     "el.addEventListener('click', handler); window.addEventListener('storage', h);",
			expected: []string{},
		},
		{
			name:     "useSearchParams orders by priority then position",
			code:     "const [searchParams] = useSearchParams(); const id = searchParams.get('id');",
			expected: []string{"useSearchParams", "searchParams.get"},
		},
		{
			name:     "router.query Next.js",
			code:     "const query = router.query.id;",
			expected: []string{"router.query"},
		},
		{
			name:     "SvelteKit $page.url",
			code:     "const url = $page.url;",
			expected: []string{"$page.url"},
		},
		{
			name:     "MessageChannel and onmessage",
			code:     "const ch = new MessageChannel(); ch.port1.onmessage = (e) => run(e.data);",
			expected: []string{"MessageChannel", "port.onmessage"},
		},
		{
			name:     "postMessage wildcard origin",
			code:     "parent.postMessage(data, '*');",
			expected: []string{"postMessage wildcard"},
		},
		{
			name:     "postMessage with explicit origin",
			code:     "parent.postMessage(data, 'https://example.com');",
			expected: []string{},
		},
		{
			name:     "no sources",
			code:     "console.log('hello');",
			expected: []string{},
		},
		{
			name:     "needs the call paren",
			code:     "var x = URLSearchParams;",
			expected: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := names(Run(tt.code, "test.js"))
			if strings.Join(got, "|") != strings.Join(tt.expected, "|") {
				t.Errorf("sources = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestFindSourcesExcludesWritesAndTailMatches(t *testing.T) {
	tests := []struct {
		name  string
		code  string
		count int
	}{
		{"assignment is a write", "router.query = {};", 0},
		{"comparison is a read", "if (router.query == x) {}", 1},
		{"strict comparison is a read", "if (router.query === x) {}", 1},
		{"identifier tail does not match", "const x = new MyURLSearchParams(a);", 0},
		{"property tail does not match", "const x = myrouter.query.id;", 0},
		{"member access matches", "const x = this.router.query.id;", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := len(FindSources(tt.code)); got != tt.count {
				t.Errorf("FindSources found %d, want %d", got, tt.count)
			}
		})
	}
}

func TestFindSinks(t *testing.T) {
	tests := []struct {
		name     string
		code     string
		expected []string
	}{
		{
			name:     "innerHTML is reported",
			code:     "element.innerHTML = userInput;",
			expected: []string{"innerHTML ="},
		},
		{
			name:     "location.href redirect",
			code:     "window.location.href = 'http://evil.com';",
			expected: []string{"location.href ="},
		},
		{
			name:     "location.href comparison is not a redirect",
			code:     "if (location.href == x) {} if (location.href === y) {}",
			expected: []string{},
		},
		{
			name:     "document.write sink",
			code:     "document.write('<script>alert(1)</script>');",
			expected: []string{"document.write"},
		},
		{
			name:     "dangerouslySetInnerHTML React",
			code:     "<div dangerouslySetInnerHTML={{__html: content}} />",
			expected: []string{"dangerouslySetInnerHTML"},
		},
		{
			name:     "window.open navigation",
			code:     "window.open(url, '_blank');",
			expected: []string{"window.open"},
		},
		{
			name:     "eval is reported",
			code:     "eval(userInput);",
			expected: []string{"eval"},
		},
		{
			name:     "jQuery html sink",
			code:     "$('#elem').html(userInput);",
			expected: []string{"jQuery.html()"},
		},
		{
			name:     "insertAdjacentHTML",
			code:     "el.insertAdjacentHTML('beforeend', html);",
			expected: []string{"insertAdjacentHTML"},
		},
		{
			name:     "Angular sanitizer bypass",
			code:     "return this.sanitizer.bypassSecurityTrustHtml(value);",
			expected: []string{"bypassSecurityTrustHtml"},
		},
		{
			name:     "no sinks",
			code:     "console.log('safe');",
			expected: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sinkNames(Run(tt.code, "test.js"))
			if strings.Join(got, "|") != strings.Join(tt.expected, "|") {
				t.Errorf("sinks = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestFindSinksOverlap(t *testing.T) {
	tests := []struct {
		name     string
		code     string
		expected []string
	}{
		{
			// Satisfies both location.href = and document.location.href =
			name:     "specific rule wins over the rule it extends",
			code:     "const t = document.location.href = u;",
			expected: []string{"document.location.href ="},
		},
		{
			name:     "same for assign",
			code:     "document.location.assign(v);",
			expected: []string{"document.location.assign"},
		},
		{
			// The two matches only partly overlap: both are real sinks.
			name: "partly overlapping matches are both kept",
			code: "$('#x').html(window.open(a));",
			// Source order: the outer rule starts first, the inner one
			// starts inside it and is kept because it is not nested.
			expected: []string{"jQuery.html()", "window.open"},
		},
		{
			name:     "generic rule still matches on its own",
			code:     "top.location.href = u;",
			expected: []string{"location.href ="},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sinkNames(Run(tt.code, "test.js"))
			if strings.Join(got, "|") != strings.Join(tt.expected, "|") {
				t.Errorf("sinks = %v, want %v", got, tt.expected)
			}
		})
	}
}

func TestFindSourcesOverlap(t *testing.T) {
	// $route.query also satisfies the shorter route.query rule.
	got := names(Run("const id = $route.query.id;", "test.js"))
	if strings.Join(got, "|") != "$route.query" {
		t.Errorf("sources = %v, want [$route.query]", got)
	}
}

func TestRunOrderAndPositions(t *testing.T) {
	code := "line1\n  location.href = u;\ndocument.write(w);\nconst p = new URLSearchParams(q);\n"
	result := Run(code, "test.js")

	if result.Target != "test.js" {
		t.Errorf("Target = %q, want %q", result.Target, "test.js")
	}
	// Sources come before sinks; within each list by priority, then position.
	want := []string{"URLSearchParams", "location.href =", "document.write"}
	if got := names(result); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("order = %v, want %v", got, want)
	}

	s := result.Sinks[0]
	if s.Line != 2 || s.Col != 3 || s.Snippet != "location.href = u;" {
		t.Errorf("sink at %d:%d %q, want 2:3 %q", s.Line, s.Col, s.Snippet, "location.href = u;")
	}
	if s.Start != 8 || s.End != 24 { // the rule consumes the byte after '='
		t.Errorf("sink span = [%d:%d), want [8:24)", s.Start, s.End)
	}

	src := result.Sources[0]
	if src.Line != 4 || src.Col != 15 || src.Snippet != "const p = new URLSearchParams(q);" {
		t.Errorf("source at %d:%d %q, want 4:15", src.Line, src.Col, src.Snippet)
	}
}

func TestRunMinifiedSnippet(t *testing.T) {
	// One long realistic minified line: the snippet is a window around the
	// match, marked with … where cut.
	pad := strings.Repeat("abcdefghij;", 18) + "abc;" // ends at byte 202
	code := pad + "window.open(u);" + pad
	result := Run(code, "min.js")

	s := result.Sinks[0]
	if s.Line != 1 || s.Col != 203 {
		t.Errorf("sink at %d:%d, want 1:203", s.Line, s.Col)
	}
	if !strings.HasPrefix(s.Snippet, "…") || !strings.HasSuffix(s.Snippet, "…") {
		t.Errorf("snippet %q should be marked as cut on both sides", s.Snippet)
	}
	if !strings.Contains(s.Snippet, "window.open(u);") {
		t.Errorf("snippet %q should contain the match", s.Snippet)
	}
	// Two context windows, the match, two 3-byte ellipses, and a little
	// slack for token widening.
	if n := len(s.Snippet); n > 2*(60+16)+15+6+4 {
		t.Errorf("snippet is %d bytes, want at most %d", n, 2*(60+16)+15+6+4)
	}
}

func TestRunSnippetDoesNotSplitTokens(t *testing.T) {
	// The default window would cut "identifier" (and the multibyte "é" with
	// it) in half; the cut must widen to the token start instead.
	code := "ab;identifier=é;" + strings.Repeat("x", 50) + ";window.open(u);" + strings.Repeat("y", 70)
	s := Run(code, "min.js").Sinks[0]
	if strings.Contains(s.Snippet, "\uFFFD") {
		t.Errorf("snippet %q splits a multibyte rune", s.Snippet)
	}
	if !strings.HasPrefix(s.Snippet, "…identifier=é;") {
		t.Errorf("snippet %q should start at the identifier", s.Snippet)
	}
	if !strings.Contains(s.Snippet, "window.open(u);") {
		t.Errorf("snippet %q should contain the match", s.Snippet)
	}
}

func TestRunSnippetElidesHugeMatches(t *testing.T) {
	// A rule with an unbounded part can match kilobytes; the snippet must
	// stay small instead of echoing the whole match.
	code := "$(" + strings.Repeat("q", 2000) + ").html(h);"
	s := Run(code, "min.js").Sinks[0]
	if len(s.Snippet) > maxSnippet {
		t.Errorf("snippet is %d bytes, want at most %d", len(s.Snippet), maxSnippet)
	}
	if !strings.HasPrefix(s.Snippet, "$(") || !strings.HasSuffix(s.Snippet, ".html(h);") {
		t.Errorf("snippet %q should keep the match head and tail", s.Snippet)
	}
}

func TestRunContextOption(t *testing.T) {
	// Punctuation keeps the word-boundary guard happy, as in real code.
	code := strings.Repeat("a", 300) + ";" + "window.open(u);" + strings.Repeat("a", 300)
	full := len(Run(code, "min.js").Sinks[0].Snippet)
	wide := len(RunWithOptions(code, "min.js", Options{Context: 150}).Sinks[0].Snippet)
	if wide <= full {
		t.Errorf("Context: 150 gave %d bytes, want more than the default %d", wide, full)
	}
	// Zero and negative values fall back to sane defaults instead of
	// returning a snippet without any context.
	zero := RunWithOptions(code, "min.js", Options{}).Sinks[0].Snippet
	if zero != Run(code, "min.js").Sinks[0].Snippet {
		t.Errorf("zero Context should behave as the default")
	}
	neg := RunWithOptions(code, "min.js", Options{Context: -1}).Sinks[0].Snippet
	if neg != Run(code, "min.js").Sinks[0].Snippet {
		t.Errorf("negative Context should behave as the default")
	}
}

func TestRunPositions(t *testing.T) {
	tests := []struct {
		name  string
		code  string
		line  int
		col   int
		snip  string
		sinks int
	}{
		{name: "CRLF line endings", code: "a;\r\nwindow.open(u);\r\n", line: 2, col: 1, snip: "window.open(u);", sinks: 1},
		{name: "UTF-8 BOM is not counted in the column", code: "\xEF\xBB\xBF  window.open(u);", line: 1, col: 3, snip: "window.open(u);", sinks: 1},
		{name: "empty input", code: "", sinks: 0},
		{name: "match on the last line without a newline", code: "a;\nwindow.open(u)", line: 2, col: 1, snip: "window.open(u)", sinks: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Run(tt.code, "t.js")
			if len(r.Sinks) != tt.sinks {
				t.Fatalf("sinks = %d, want %d", len(r.Sinks), tt.sinks)
			}
			if tt.sinks == 0 {
				return
			}
			s := r.Sinks[0]
			if s.Line != tt.line || s.Col != tt.col || s.Snippet != tt.snip {
				t.Errorf("got %d:%d %q, want %d:%d %q", s.Line, s.Col, s.Snippet, tt.line, tt.col, tt.snip)
			}
		})
	}
}

func TestRunNeverReturnsNilLists(t *testing.T) {
	r := Run("console.log('nothing here');", "t.js")
	if r.Sources == nil || r.Sinks == nil {
		t.Errorf("Sources/Sinks must be empty slices, not nil, so they encode as []")
	}
	if r.HasFindings() {
		t.Errorf("HasFindings = true for a result without findings")
	}
}

func TestLineNumber(t *testing.T) {
	tests := []struct {
		name     string
		code     string
		offset   int
		expected int
	}{
		{"first line", "var x = 1;", 5, 1},
		{"second line", "var x = 1;\nvar y = 2;", 15, 2},
		{"third line", "line1\nline2\nline3", 12, 3},
		{"offset at start", "test", 0, 1},
		{"offset past the end", "a\nb", 99, 2},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if line := lineNumber(tt.code, tt.offset); line != tt.expected {
				t.Errorf("lineNumber = %d, want %d", line, tt.expected)
			}
		})
	}
}

func TestLineIndexMatchesLineNumber(t *testing.T) {
	// locate must agree with the simple reference implementation on every
	// byte offset, including those inside multibyte runes.
	code := "a;\r\n\xEF\xBB\xBFwindow.open(u);\n\nx"
	idx := newLineIndex(code)
	for off := 0; off <= len(code); off++ {
		line, start, end, col := idx.locate(off)
		if line != lineNumber(code, off) {
			t.Fatalf("offset %d: locate line = %d, want %d", off, line, lineNumber(code, off))
		}
		if col != off-start+1 {
			t.Fatalf("offset %d: col = %d, want %d", off, col, off-start+1)
		}
		if text := code[start:end]; strings.ContainsAny(text, "\r\n") {
			t.Fatalf("offset %d: bad line bounds [%d:%d) = %q", off, start, end, text)
		}
		// Newline bytes terminate their own line, so they may sit one past
		// its end; every other offset must be inside the bounds.
		if c := code[off%len(code)]; c != '\r' && c != '\n' && (off < start || off > end) {
			t.Fatalf("offset %d outside line bounds [%d:%d)", off, start, end)
		}
	}
	if line, _, _, _ := idx.locate(-5); line != 1 {
		t.Errorf("negative offset resolved to line %d, want 1", line)
	}
}

func TestExtractSnippet(t *testing.T) {
	t.Run("short line is kept whole", func(t *testing.T) {
		line := "var x = location.hash;"
		if got := extractSnippet(line, 8, 21, 60); got != line {
			t.Errorf("extractSnippet = %q, want the whole line %q", got, line)
		}
	})

	t.Run("long line is cut to a window around the match", func(t *testing.T) {
		line := strings.Repeat("abcdefghij;", 9) + "location.hash;" + strings.Repeat("abcdefghij;", 9)
		got := extractSnippet(line, 99, 112, 60)
		if !strings.HasPrefix(got, "…") || !strings.HasSuffix(got, "…") {
			t.Errorf("snippet %q should be marked as cut on both sides", got)
		}
		if !strings.Contains(got, "location.hash;") {
			t.Errorf("snippet %q should contain the match", got)
		}
		if len(got) > 2*(60+maxTokenWiden)+14+6+4 {
			t.Errorf("snippet is %d bytes, unbounded growth", len(got))
		}
	})

	t.Run("widening does not split an identifier", func(t *testing.T) {
		line := "ab;identifier=é;" + strings.Repeat("x", 50) + ";window.open(u);" + strings.Repeat("y", 70)
		// A naive window would cut "identifier" (and the multibyte "é" with
		// it) in half; the cut must widen to the token start instead.
		got := extractSnippet(line, 68, 80, 60)
		if strings.Contains(got, "\uFFFD") {
			t.Errorf("snippet %q splits a multibyte rune", got)
		}
		if !strings.HasPrefix(got, "…identifier=é;") {
			t.Errorf("snippet %q should start at the identifier", got)
		}
		if !strings.Contains(got, "window.open(") {
			t.Errorf("snippet %q should contain the match", got)
		}
	})

	t.Run("huge match is elided", func(t *testing.T) {
		line := "$(" + strings.Repeat("q", 2000) + ").html(h);"
		got := extractSnippet(line, 0, 2012, 60)
		if len(got) > maxSnippet {
			t.Errorf("snippet is %d bytes, want at most %d", len(got), maxSnippet)
		}
		if !strings.HasPrefix(got, "$(") || !strings.HasSuffix(got, ".html(h);") {
			t.Errorf("snippet %q should keep the match head and tail", got)
		}
	})

	t.Run("context is at least one byte", func(t *testing.T) {
		line := strings.Repeat("a", 300) + ";window.open(u);" + strings.Repeat("a", 300)
		got := extractSnippet(line, 301, 313, 0)
		if !strings.Contains(got, "window.open(") {
			t.Errorf("snippet %q lost the match", got)
		}
	})
}

func TestIsAssignmentLHS(t *testing.T) {
	tests := []struct {
		name     string
		rest     string
		expected bool
	}{
		{"assignment", "= value", true},
		{"assignment with space", "  = value", true},
		{"assignment at end of input", "=", true},
		{"equality", "== value", false},
		{"strict equality", "=== value", false},
		{"arrow", "=> value", false},
		{"not assignment", "value", false},
		{"empty", "", false},
		{"plus equals", "+= value", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isAssignmentLHS(tt.rest); got != tt.expected {
				t.Errorf("isAssignmentLHS(%q) = %v, want %v", tt.rest, got, tt.expected)
			}
		})
	}
}

func TestPatternsStartWithLiteral(t *testing.T) {
	// Every rule must begin with a literal so the regexp engine can jump
	// between candidates. An optional prefix or a leading \b silently
	// switches it to trying every byte of the input.
	var all []Definition
	all = append(all, SourceDefinitions...)
	all = append(all, SinkDefinitions...)

	seen := map[string]bool{}
	for _, d := range all {
		if seen[d.Name] {
			t.Errorf("duplicate rule name %q", d.Name)
		}
		seen[d.Name] = true

		// regexp.Compile parses then simplifies; mirror that so the check
		// sees the same tree the engine compiles.
		parsed, err := syntax.Parse(d.Pattern, syntax.Perl)
		if err != nil {
			t.Errorf("%s: %v", d.Name, err)
			continue
		}
		concat := parsed.Simplify()
		first := concat
		if concat.Op == syntax.OpConcat && len(concat.Sub) > 0 {
			first = concat.Sub[0]
		}
		if first.Op != syntax.OpLiteral {
			t.Errorf("%s: pattern %q starts with %v, want a literal", d.Name, d.Pattern, first.Op)
		}
	}
}

// benchCode is a synthetic minified bundle: one long line mixing filler
// statements with sinks and sources.
var benchCode = func() string {
	var b strings.Builder
	for i := 0; i < 4000; i++ {
		switch i % 20 {
		case 0:
			b.WriteString("window.open(t,\"_blank\");")
		case 5:
			b.WriteString("document.location.href=n;")
		case 10:
			b.WriteString("var p=new URLSearchParams(location.search);")
		default:
			b.WriteString("var a=1,b=2;function f(e){return e+a*b};")
		}
	}
	return b.String()
}()

func BenchmarkRun(b *testing.B) {
	b.SetBytes(int64(len(benchCode)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		Run(benchCode, "bench.js")
	}
}

func BenchmarkLineIndex(b *testing.B) {
	idx := newLineIndex(benchCode)
	offsets := []int{}
	for i := 0; i < 2000; i++ {
		offsets = append(offsets, (i*997)%len(benchCode))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, off := range offsets {
			idx.locate(off)
		}
	}
}
