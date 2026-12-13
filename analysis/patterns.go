package analysis

import (
	"regexp"
	"sort"
)

// Definition is one detection rule: a pattern plus how a match is reported.
//
// Patterns start with a literal (for example "location.href" rather than an
// optional "window." prefix) so that the regexp engine can jump between
// candidate positions instead of trying every byte of the input.
type Definition struct {
	Name        string
	Pattern     string
	Description string
	Category    string
}

// rule is a Definition with its compiled pattern.
type rule struct {
	Definition
	re *regexp.Regexp
}

// hit is one match of a rule in the input.
type hit struct {
	rule       *rule
	start, end int
}

// compile builds the rules for defs.
func compile(defs []Definition) []rule {
	rules := make([]rule, len(defs))
	for i, d := range defs {
		rules[i] = rule{Definition: d, re: regexp.MustCompile(d.Pattern)}
	}
	return rules
}

// find runs rules over code and returns the matches in source order. keep,
// when not nil, can reject a match (source reads that are really assignments
// are dropped this way).
//
// Matches of different rules covering the same spot are collapsed to the
// longest one: "document.location.href = x" is reported once, by the more
// specific document.location rule, instead of once per rule it satisfies.
func find(code string, rules []rule, keep func(start, end int) bool) []hit {
	var hits []hit
	for i := range rules {
		r := &rules[i]
		for _, loc := range r.re.FindAllStringIndex(code, -1) {
			if !startsOnWordBoundary(code, loc[0]) {
				continue
			}
			if keep != nil && !keep(loc[0], loc[1]) {
				continue
			}
			hits = append(hits, hit{rule: r, start: loc[0], end: loc[1]})
		}
	}
	return dropNested(hits)
}

// dropNested sorts hits by start (longest first among equals) and removes the
// ones lying entirely inside the previous kept match. Partly overlapping
// matches (a sink used as an argument of another sink) are kept.
func dropNested(hits []hit) []hit {
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].start != hits[j].start {
			return hits[i].start < hits[j].start
		}
		return hits[i].end > hits[j].end
	})
	out := hits[:0]
	lastEnd := -1
	for _, h := range hits {
		if h.end <= lastEnd {
			continue
		}
		out = append(out, h)
		lastEnd = h.end
	}
	return out
}

// startsOnWordBoundary reports whether a match beginning with an identifier
// character is the whole identifier and not the tail of a longer one, so that
// "MyURLSearchParams(" does not count as "URLSearchParams(".
func startsOnWordBoundary(code string, start int) bool {
	if start == 0 || !isWord(code[start]) {
		return true
	}
	return !isWord(code[start-1])
}
