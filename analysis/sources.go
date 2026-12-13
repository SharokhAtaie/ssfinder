// Package analysis scans JavaScript for DOM XSS sources and sinks.
package analysis

import "strings"

// Source represents a DOM XSS source (user-controllable input).
type Source struct {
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

// Predefined DOM XSS sources (user-controllable data).
// Only attacker-controllable inputs that can directly reach sinks.
var SourceDefinitions = []Definition{
	// Browser URL properties - directly attacker-controlled
	{"URLSearchParams", `URLSearchParams\s*\(`, "URL params", "URL"},
	{"searchParams.get", `searchParams\.get\s*\(`, "Get URL param", "URL"},
	{"searchParams.getAll", `searchParams\.getAll\s*\(`, "Get all URL params", "URL"},

	// Message - attacker can send cross-origin messages
	{"postMessage listener", `addEventListener\s*\(\s*['"]message['"]`, "PostMessage listener", "Message"},
	{"postMessage wildcard", `\.postMessage\s*\([^,]+,\s*['"]\*['"]`, "postMessage with wildcard origin", "Message"},
	{"MessageChannel", `MessageChannel\s*\(`, "MessageChannel creation", "Message"},
	{"port.onmessage", `\.onmessage\s*=[^=]`, "Port message handler", "Message"},

	// React / React Router
	{"useSearchParams", `useSearchParams\s*\(`, "React Router query", "React"},
	{"useParams", `useParams\s*\(`, "React Router params", "React"},

	// Next.js / Vue Router
	{"router.query", `router\.query\b`, "Next.js route query", "Router"},
	{"route.query", `route\.query\b`, "Vue/React route query", "Router"},
	{"route.params", `route\.params\b`, "Vue/React route params", "Router"},
	{"$route.query", `\$route\.query\b`, "Vue route query", "Router"},
	{"$route.params", `\$route\.params\b`, "Vue route params", "Router"},

	// Svelte / SvelteKit
	{"$page.url", `\$page\.url\b`, "SvelteKit page URL", "Svelte"},
	{"$page.params", `\$page\.params\b`, "SvelteKit page params", "Svelte"},
}

var sourceRules = compile(SourceDefinitions)

// FindSources returns all source occurrences in code, in source order. Line
// and column refer to code as given.
func FindSources(code string) []Source {
	return findSources(code, DefaultContext)
}

func findSources(code string, context int) []Source {
	// A source that is being assigned to ("router.query = x") is a write, not
	// a read of user input. Comparisons ("router.query == x") are reads.
	hits := find(code, sourceRules, func(_, end int) bool {
		return !isAssignmentLHS(code[end:])
	})
	idx := newLineIndex(code)
	out := make([]Source, 0, len(hits))
	for _, h := range hits {
		line, start, end, col := idx.locate(h.start)
		out = append(out, Source{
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

// isAssignmentLHS reports whether rest (the text following a match) continues
// with a plain assignment. "==" and "===" are comparisons, "=>" is an arrow.
func isAssignmentLHS(rest string) bool {
	rest = strings.TrimLeft(rest, " \t")
	return strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "==") && !strings.HasPrefix(rest, "=>")
}
