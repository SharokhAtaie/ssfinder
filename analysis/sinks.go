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
	{Name: "location.href =", Pattern: `location\.href\s*=[^=]`, Description: "URL redirect", Category: "Navigation"},
	{Name: "location.replace", Pattern: `location\.replace\s*\(`, Description: "URL replace", Category: "Navigation"},
	{Name: "location.assign", Pattern: `location\.assign\s*\(`, Description: "URL assign", Category: "Navigation"},
	{Name: "window.open", Pattern: `window\.open\s*\(`, Description: "Window open", Category: "Navigation"},
	{Name: "window.location =", Pattern: `window\.location\s*=[^=]`, Description: "Window location assignment", Category: "Navigation"},
	{Name: "document.location =", Pattern: `document\.location\s*=[^=]`, Description: "Document location assignment", Category: "Navigation"},
	{Name: "document.location.href =", Pattern: `document\.location\.href\s*=[^=]`, Description: "Document location href", Category: "Navigation"},
	{Name: "document.location.replace", Pattern: `document\.location\.replace\s*\(`, Description: "Document location replace", Category: "Navigation"},
	{Name: "document.location.assign", Pattern: `document\.location\.assign\s*\(`, Description: "Document location assign", Category: "Navigation"},

	// Code Execution (CRITICAL)
	{Name: "eval", Pattern: `eval\s*\(`, Description: "eval code execution", Category: "Execution"},
	{Name: "new Function", Pattern: `new\s+Function\s*\(`, Description: "Function constructor", Category: "Execution"},
	{
		Name:           "setTimeout/setInterval",
		Pattern:        `set(?:Timeout|Interval)\s*\(`,
		ExcludePattern: `set(?:Timeout|Interval)\s*\(\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[a-zA-Z_$][\w$]*(?:\.[a-zA-Z_$][\w$]*)*\s*=>|[a-zA-Z_$][\w$]*(?:\.[a-zA-Z_$][\w$]*)*\s*[,)])`,
		Description:    "Timer with code string",
		Category:       "Execution",
	},

	// DOM HTML Injection (HIGH - direct XSS)
	{Name: "document.write", Pattern: `document\.write\s*\(`, Description: "document.write", Category: "DOM"},
	{Name: "document.writeln", Pattern: `document\.writeln\s*\(`, Description: "document.writeln", Category: "DOM"},
	{Name: "insertAdjacentHTML", Pattern: `\.insertAdjacentHTML\s*\(`, Description: "insertAdjacentHTML", Category: "DOM"},
	{Name: "innerHTML =", Pattern: `\.innerHTML\s*\+?=\s*[^=]`, Description: "innerHTML assignment", Category: "DOM"},
	{Name: "outerHTML =", Pattern: `\.outerHTML\s*\+?=\s*[^=]`, Description: "outerHTML assignment", Category: "DOM"},
	{Name: "srcdoc =", Pattern: `\.srcdoc\s*=\s*[^=]`, Description: "iframe srcdoc assignment", Category: "DOM"},
	{Name: "createContextualFragment", Pattern: `\.createContextualFragment\s*\(`, Description: "Range.createContextualFragment", Category: "DOM"},
	{Name: "parseFromString", Pattern: `\.parseFromString\s*\(`, Description: "DOMParser.parseFromString", Category: "DOM"},
	{Name: "setAttribute(src/srcdoc/href)", Pattern: `\.setAttribute\s*\(\s*['"](?:src|srcdoc|href)['"]`, Description: "setAttribute URL/HTML attribute", Category: "DOM"},
	{Name: "script.src =", Pattern: `script[a-zA-Z0-9_$]*\.src\s*=\s*[^=]`, Description: "Dynamic script src", Category: "DOM"},
	{Name: "iframe.src =", Pattern: `iframe[a-zA-Z0-9_$]*\.src\s*=\s*[^=]`, Description: "Dynamic iframe src", Category: "DOM"},
	{Name: "frame.src =", Pattern: `frame[a-zA-Z0-9_$]*\.src\s*=\s*[^=]`, Description: "Dynamic frame src", Category: "DOM"},

	// React (MEDIUM) - raw JSX and compiled Webpack/Babel object literals
	{Name: "dangerouslySetInnerHTML", Pattern: `dangerouslySetInnerHTML\s*[:=]\s*\{`, Description: "dangerouslySetInnerHTML usage", Category: "React"},

	// Vue (MEDIUM) - raw directive and compiled render output
	{Name: "v-html", Pattern: `v-html\s*=`, Description: "v-html directive", Category: "Vue"},
	{Name: "domProps innerHTML", Pattern: `domProps\s*:\s*\{\s*innerHTML\s*:`, Description: "Compiled Vue domProps innerHTML", Category: "Vue"},

	// Angular (MEDIUM)
	{Name: "bypassSecurityTrustHtml", Pattern: `bypassSecurityTrustHtml\s*\(`, Description: "bypassSecurityTrustHtml", Category: "Angular"},
	{Name: "bypassSecurityTrustScript", Pattern: `bypassSecurityTrustScript\s*\(`, Description: "bypassSecurityTrustScript", Category: "Angular"},
	{Name: "bypassSecurityTrustUrl", Pattern: `bypassSecurityTrustUrl\s*\(`, Description: "bypassSecurityTrustUrl", Category: "Angular"},
	{Name: "bypassSecurityTrustResourceUrl", Pattern: `bypassSecurityTrustResourceUrl\s*\(`, Description: "bypassSecurityTrustResourceUrl", Category: "Angular"},

	// jQuery (MEDIUM)
	{Name: "jQuery.html()", Pattern: `\$\([^)]+\)\.html\s*\(`, Description: "jQuery .html()", Category: "jQuery"},
	{Name: "jQuery.append()", Pattern: `\$\([^)]+\)\.append\s*\(`, Description: "jQuery .append()", Category: "jQuery"},
	{Name: "jQuery.prepend()", Pattern: `\$\([^)]+\)\.prepend\s*\(`, Description: "jQuery .prepend()", Category: "jQuery"},
	{Name: "jQuery.after()", Pattern: `\$\([^)]+\)\.after\s*\(`, Description: "jQuery .after()", Category: "jQuery"},
	{Name: "jQuery.before()", Pattern: `\$\([^)]+\)\.before\s*\(`, Description: "jQuery .before()", Category: "jQuery"},
	{Name: "jQuery.replaceWith()", Pattern: `\$\([^)]+\)\.replaceWith\s*\(`, Description: "jQuery .replaceWith()", Category: "jQuery"},
	{Name: "$.parseHTML", Pattern: `\$\.parseHTML\s*\(`, Description: "$.parseHTML()", Category: "jQuery"},
	{Name: "jQuery().html()", Pattern: `jQuery\([^)]+\)\.html\s*\(`, Description: "jQuery .html()", Category: "jQuery"},
	{Name: "jQuery().append()", Pattern: `jQuery\([^)]+\)\.append\s*\(`, Description: "jQuery .append()", Category: "jQuery"},
	{Name: "jQuery().prepend()", Pattern: `jQuery\([^)]+\)\.prepend\s*\(`, Description: "jQuery .prepend()", Category: "jQuery"},
	{Name: "jQuery().after()", Pattern: `jQuery\([^)]+\)\.after\s*\(`, Description: "jQuery .after()", Category: "jQuery"},
	{Name: "jQuery().before()", Pattern: `jQuery\([^)]+\)\.before\s*\(`, Description: "jQuery .before()", Category: "jQuery"},
	{Name: "jQuery().replaceWith()", Pattern: `jQuery\([^)]+\)\.replaceWith\s*\(`, Description: "jQuery .replaceWith()", Category: "jQuery"},
	{Name: "jQuery.parseHTML()", Pattern: `jQuery\.parseHTML\s*\(`, Description: "jQuery.parseHTML()", Category: "jQuery"},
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
