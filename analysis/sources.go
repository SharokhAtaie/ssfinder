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
	{
		Name:           "URLSearchParams",
		Pattern:        `URLSearchParams\s*\(`,
		ExcludePattern: `\bnew\s+URLSearchParams\s*\(\s*(?:\)|\{)`,
		Description:    "URL params",
		Category:       "URL",
	},
	{Name: "searchParams.get", Pattern: `searchParams\.get\s*\(`, Description: "Get URL param", Category: "URL"},
	{Name: "searchParams.getAll", Pattern: `searchParams\.getAll\s*\(`, Description: "Get all URL params", Category: "URL"},
	{Name: "location.hash", Pattern: `location\.hash\b`, ExcludePattern: `location\.hash\s*\+?=\s*[^=]`, Description: "location.hash", Category: "URL"},
	{Name: "location.search", Pattern: `location\.search\b`, ExcludePattern: `location\.search\s*\+?=\s*[^=]`, Description: "location.search", Category: "URL"},
	{Name: "location.href", Pattern: `location\.href\b`, ExcludePattern: `location\.href\s*\+?=\s*[^=]`, Description: "location.href read", Category: "URL"},
	{Name: "location.pathname", Pattern: `location\.pathname\b`, ExcludePattern: `location\.pathname\s*\+?=\s*[^=]`, Description: "location.pathname", Category: "URL"},
	{Name: "document.URL", Pattern: `document\.(?:URL|documentURI)\b`, Description: "document.URL", Category: "URL"},
	{Name: "document.referrer", Pattern: `document\.referrer\b`, Description: "document.referrer", Category: "URL"},
	{Name: "window.name", Pattern: `window\.name\b`, ExcludePattern: `window\.name\s*\+?=\s*[^=]`, Description: "window.name", Category: "URL"},

	// Message - attacker can send cross-origin messages
	{Name: "postMessage listener", Pattern: `addEventListener\s*\(\s*['"]message['"]`, Description: "PostMessage listener", Category: "Message"},
	{Name: "postMessage wildcard", Pattern: `\.postMessage\s*\([^,]+,\s*['"]\*['"]`, Description: "postMessage with wildcard origin", Category: "Message"},
	{Name: "MessageChannel", Pattern: `MessageChannel\s*\(`, Description: "MessageChannel creation", Category: "Message"},
	{Name: "port.onmessage", Pattern: `\.onmessage\s*=[^=]`, Description: "Port message handler", Category: "Message"},

	// React / React Router
	{Name: "useSearchParams", Pattern: `useSearchParams\s*\(`, Description: "React Router query", Category: "React"},
	{Name: "useParams", Pattern: `useParams\s*\(`, Description: "React Router params", Category: "React"},
	{Name: "useLocation", Pattern: `useLocation\s*\(`, Description: "React Router location", Category: "React"},

	// Next.js / Vue Router
	{Name: "router.query", Pattern: `router\.query\b`, Description: "Next.js route query", Category: "Router"},
	{Name: "route.query", Pattern: `route\.query\b`, Description: "Vue/React route query", Category: "Router"},
	{Name: "route.params", Pattern: `route\.params\b`, Description: "Vue/React route params", Category: "Router"},
	{Name: "$route.query", Pattern: `\$route\.query\b`, Description: "Vue route query", Category: "Router"},
	{Name: "$route.params", Pattern: `\$route\.params\b`, Description: "Vue route params", Category: "Router"},

	// Svelte / SvelteKit
	{Name: "$page.url", Pattern: `\$page\.url\b`, Description: "SvelteKit page URL", Category: "Svelte"},
	{Name: "$page.params", Pattern: `\$page\.params\b`, Description: "SvelteKit page params", Category: "Svelte"},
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
