package analysis

import "strings"

// Result holds the full analysis result for one file/URL.
type Result struct {
	Target  string
	Sources []Source
	Sinks   []Sink
}

// Options tunes the analysis. The zero value is the default.
type Options struct {
	// Context is the number of code bytes kept on each side of a match when
	// its line is too long to show whole (typically a minified file).
	// 0 means DefaultContext, the minimum is 1.
	Context int
}

// Run finds all sources and sinks in code with default options.
func Run(code, target string) *Result {
	return RunWithOptions(code, target, Options{})
}

// RunWithOptions finds all sources and sinks in code. Findings are ordered by
// position, and each carries its 1-based line and byte column in
// code as given (a file on disk, or a response body), so the position can be
// checked directly against the original even for minified input.
func RunWithOptions(code, target string, opts Options) *Result {
	if opts.Context <= 0 {
		opts.Context = DefaultContext
	}
	code = strings.TrimPrefix(code, "\xEF\xBB\xBF") // UTF-8 BOM: editors hide it, so columns must not count it
	return &Result{
		Target:  target,
		Sources: findSources(code, opts.Context),
		Sinks:   findSinks(code, opts.Context),
	}
}

// HasFindings reports whether r has at least one source or sink.
func (r *Result) HasFindings() bool {
	return len(r.Sources) > 0 || len(r.Sinks) > 0
}
