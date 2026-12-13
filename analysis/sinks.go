package analysis

// Sink represents a dangerous DOM XSS sink.
type Sink struct {
	Name        string
	Pattern     string `json:"-"`
	Description string
	Category    string
	Line        int    // 1-based line in the input
	Col         int    // 1-based byte column in Line
	Snippet     string // code around the match
	Start       int    `json:"-"` // byte offset of the match in the input
	End         int    `json:"-"`
}

// SinkDefinitions define dangerous sinks for DOM XSS.
// Only directly exploitable sinks are included to minimize false positives.
// Where a specific rule extends a generic one
// (document.location.href = extends location.href =) the match is reported
// once, by the specific rule.
var SinkDefinitions = []Definition{
	// Navigation / URL Redirection (CRITICAL)
	{"location.href =", `location\.href\s*=[^=]`, "URL redirect", "Navigation"},
	{"location.replace", `location\.replace\s*\(`, "URL replace", "Navigation"},
	{"location.assign", `location\.assign\s*\(`, "URL assign", "Navigation"},
	{"window.open", `window\.open\s*\(`, "Window open", "Navigation"},
	{"document.location =", `document\.location\s*=[^=]`, "Document location assignment", "Navigation"},
	{"document.location.href =", `document\.location\.href\s*=[^=]`, "Document location href", "Navigation"},
	{"document.location.replace", `document\.location\.replace\s*\(`, "Document location replace", "Navigation"},
	{"document.location.assign", `document\.location\.assign\s*\(`, "Document location assign", "Navigation"},

	// DOM HTML Injection (HIGH - direct XSS)
	{"document.write", `document\.write\s*\(`, "document.write", "DOM"},
	{"document.writeln", `document\.writeln\s*\(`, "document.writeln", "DOM"},
	{"insertAdjacentHTML", `\.insertAdjacentHTML\s*\(`, "insertAdjacentHTML", "DOM"},

	// React (MEDIUM)
	{"dangerouslySetInnerHTML", `dangerouslySetInnerHTML\s*=\s*\{`, "dangerouslySetInnerHTML usage", "React"},

	// Vue (MEDIUM)
	{"v-html", `v-html\s*=`, "v-html directive", "Vue"},

	// Angular (MEDIUM)
	{"bypassSecurityTrustHtml", `bypassSecurityTrustHtml\s*\(`, "bypassSecurityTrustHtml", "Angular"},
	{"bypassSecurityTrustScript", `bypassSecurityTrustScript\s*\(`, "bypassSecurityTrustScript", "Angular"},
	{"bypassSecurityTrustUrl", `bypassSecurityTrustUrl\s*\(`, "bypassSecurityTrustUrl", "Angular"},
	{"bypassSecurityTrustResourceUrl", `bypassSecurityTrustResourceUrl\s*\(`, "bypassSecurityTrustResourceUrl", "Angular"},

	// jQuery (MEDIUM)
	{"jQuery.html()", `\$\([^)]+\)\.html\s*\(`, "jQuery .html()", "jQuery"},
	{"jQuery.append()", `\$\([^)]+\)\.append\s*\(`, "jQuery .append()", "jQuery"},
	{"jQuery.prepend()", `\$\([^)]+\)\.prepend\s*\(`, "jQuery .prepend()", "jQuery"},
	{"jQuery.after()", `\$\([^)]+\)\.after\s*\(`, "jQuery .after()", "jQuery"},
	{"jQuery.before()", `\$\([^)]+\)\.before\s*\(`, "jQuery .before()", "jQuery"},
	{"jQuery.replaceWith()", `\$\([^)]+\)\.replaceWith\s*\(`, "jQuery .replaceWith()", "jQuery"},
	{"$.parseHTML", `\$\.parseHTML\s*\(`, "$.parseHTML()", "jQuery"},
}

var sinkRules = compile(SinkDefinitions)

// FindSinks returns all sink occurrences in code, in source order. Line and
// column refer to code as given.
func FindSinks(code string) []Sink {
	return findSinks(code, DefaultContext)
}

func findSinks(code string, context int) []Sink {
	hits := find(code, sinkRules, nil)
	idx := newLineIndex(code)
	out := make([]Sink, 0, len(hits))
	for _, h := range hits {
		line, start, end, col := idx.locate(h.start)
		out = append(out, Sink{
			Name:        h.rule.Name,
			Pattern:     h.rule.Pattern,
			Description: h.rule.Description,
			Category:    h.rule.Category,
			Line:        line,
			Col:         col,
			Snippet:     extractSnippet(code[start:end], h.start-start, h.end-start, context),
			Start:       h.start,
			End:         h.end,
		})
	}
	return out
}
