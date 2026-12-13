// Package output formats analysis results for terminals (text) and for
// programs (JSON).
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/SharokhAtaie/ssfinder/analysis"
)

// ANSI colors, used only when the output is an interactive terminal.
const (
	Reset  = "\033[0m"
	Bold   = "\033[1m"
	Dim    = "\033[2m"
	Green  = "\033[32m"
	Yellow = "\033[33m"
	Cyan   = "\033[36m"
	Red    = "\033[31m"
)

const (
	lineWidth     = 72  // width of the ─ separators
	maxCodeRunes  = 200 // longest snippet shown in text output
	maxJSONErrors = 50  // errors listed in the JSON summary
)

// sinkCategoryOrder: Critical/High severity first, then Medium, then Low
var sinkCategoryOrder = map[string]int{
	"Navigation": 0, "Execution": 1, "DOM": 2,
	"React": 3, "Vue": 4, "Angular": 5, "jQuery": 6,
}

// sourceCategoryOrder: URL and frameworks first, then Storage, then others
var sourceCategoryOrder = map[string]int{
	"URL": 0, "React": 1, "Router": 2, "Svelte": 3, "Message": 4, "Storage": 5,
}

// SinkSeverity ranks a sink category by how directly it acts on
// attacker-controlled data. It matches the severity the rule groups are
// documented with in the analysis package.
func SinkSeverity(category string) string {
	switch category {
	case "Navigation", "Execution":
		return "critical"
	case "DOM":
		return "high"
	case "React", "Vue", "Angular", "jQuery":
		return "medium"
	}
	return "low"
}

// Error is one target that could not be analyzed, or one invalid input.
type Error struct {
	Target string `json:"target"`
	Error  string `json:"error"`
}

// Count is the finding total of one target, for the summary view.
type Count struct {
	Target  string `json:"target"`
	Sources int    `json:"sources"`
	Sinks   int    `json:"sinks"`
}

// Summary describes a whole run.
type Summary struct {
	Files         int     `json:"files"`         // local files scanned
	URLs          int     `json:"urls"`          // remote URLs scanned
	Failed        int     `json:"failed"`        // targets that could not be scanned
	WithFindings  int     `json:"with_findings"` // targets with at least one source or sink
	Sources       int     `json:"sources"`
	Sinks         int     `json:"sinks"`
	Errors        []Error `json:"errors,omitempty"`         // first maxJSONErrors failures
	ErrorsOmitted int     `json:"errors_omitted,omitempty"` // failures not listed in Errors
	Targets       []Count `json:"targets,omitempty"`        // per-target counts (summary view only)
}

// Finding is one source or sink in the JSON output. Line and Col locate it in
// the target as stored (1-based; Col counts bytes), so the position can be
// checked against the original file or response.
type Finding struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Severity    string `json:"severity,omitempty"` // sinks only
	Line        int    `json:"line"`
	Col         int    `json:"col"`
	Code        string `json:"code"` // the matched line, or a window around the match on long lines
}

// Result is the JSON report of one target.
type Result struct {
	Target  string    `json:"target"`
	Sources []Finding `json:"sources"`
	Sinks   []Finding `json:"sinks"`
}

// Document is the JSON output: the summary first, then every target with
// findings, in input order. It is a single compact line so that it parses in
// one call and costs as few tokens as possible.
type Document struct {
	Summary Summary  `json:"summary"`
	Results []Result `json:"results"`
}

// SummaryDocument is the JSON output of the summary view: totals and
// per-target counts, without the findings.
type SummaryDocument struct {
	Summary Summary `json:"summary"`
}

// Summarize counts what a run scanned and found. results holds the targets
// with findings; files and urls are the numbers of targets scanned of each
// kind, including those without findings.
func Summarize(results []*analysis.Result, files, urls int, errs []Error) Summary {
	s := Summary{Files: files, URLs: urls, Failed: len(errs), WithFindings: len(results)}
	for _, r := range results {
		s.Sources += len(r.Sources)
		s.Sinks += len(r.Sinks)
	}
	if len(errs) > maxJSONErrors {
		s.Errors, s.ErrorsOmitted = errs[:maxJSONErrors], len(errs)-maxJSONErrors
	} else {
		s.Errors = errs
	}
	return s
}

// WithCounts returns a copy of s that lists each target's totals, most
// findings first. It is what the summary view reports.
func (s Summary) WithCounts(results []*analysis.Result) Summary {
	s.Targets = make([]Count, 0, len(results))
	for _, r := range results {
		s.Targets = append(s.Targets, Count{Target: r.Target, Sources: len(r.Sources), Sinks: len(r.Sinks)})
	}
	sort.Slice(s.Targets, func(i, j int) bool {
		a, b := s.Targets[i], s.Targets[j]
		if a.Sinks+a.Sources != b.Sinks+b.Sources {
			return a.Sinks+a.Sources > b.Sinks+b.Sources
		}
		return a.Target < b.Target
	})
	return s
}

// NewDocument assembles the full JSON report. Within a result, findings are
// ordered by category priority then position, as in the text output.
func NewDocument(results []*analysis.Result, s Summary) Document {
	doc := Document{Summary: s, Results: make([]Result, 0, len(results))}
	for _, r := range results {
		res := Result{Target: r.Target, Sources: []Finding{}, Sinks: []Finding{}}
		for _, f := range sortedSinks(r.Sinks) {
			res.Sinks = append(res.Sinks, Finding{
				Name: f.Name, Description: f.Description, Severity: SinkSeverity(f.Category),
				Line: f.Line, Col: f.Col, Code: f.Snippet,
			})
		}
		for _, f := range sortedSources(r.Sources) {
			res.Sources = append(res.Sources, Finding{
				Name: f.Name, Description: f.Description,
				Line: f.Line, Col: f.Col, Code: f.Snippet,
			})
		}
		doc.Results = append(doc.Results, res)
	}
	return doc
}

// WriteJSON encodes v as a single compact line. HTML escaping is off so that
// code keeps <, > and && as written instead of becoming \u003c and \u0026.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func sortedSinks(in []analysis.Sink) []analysis.Sink {
	out := append([]analysis.Sink(nil), in...)
	sort.SliceStable(out, func(i, j int) bool {
		return less(sinkCategoryOrder, out[i].Category, out[j].Category, out[i].Line, out[j].Line, out[i].Col, out[j].Col)
	})
	return out
}

func sortedSources(in []analysis.Source) []analysis.Source {
	out := append([]analysis.Source(nil), in...)
	sort.SliceStable(out, func(i, j int) bool {
		return less(sourceCategoryOrder, out[i].Category, out[j].Category, out[i].Line, out[j].Line, out[i].Col, out[j].Col)
	})
	return out
}

// less orders findings by category priority (unknown categories last), then
// position.
func less(order map[string]int, catI, catJ string, lineI, lineJ, colI, colJ int) bool {
	oi, ok := order[catI]
	if !ok {
		oi = 99
	}
	oj, ok := order[catJ]
	if !ok {
		oj = 99
	}
	if oi != oj {
		return oi < oj
	}
	if lineI != lineJ {
		return lineI < lineJ
	}
	return colI < colJ
}

// PrintResult prints the findings of one target in the text format.
func PrintResult(w io.Writer, r *analysis.Result, color bool) {
	fmt.Fprintln(w)
	fmt.Fprintf(w, "%s %s\n", paint(Bold, "▸ Target", color), paint(Cyan, r.Target, color))
	fmt.Fprintln(w, strings.Repeat("─", lineWidth))
	fmt.Fprintf(w, "  %s  %s\n", count("Sources", len(r.Sources), Green, color), count("Sinks", len(r.Sinks), Yellow, color))
	fmt.Fprintln(w)

	sinks := sortedSinks(r.Sinks)
	if len(sinks) > 0 {
		printSection(w, "Sinks", color)
		for _, s := range sinks {
			fmt.Fprintf(w, "  %s %-11s | %s | %s\n", sinkLabel(s.Category, color), position(s.Line, s.Col), s.Name, clip(s.Snippet))
		}
		fmt.Fprintln(w)
	}

	sources := sortedSources(r.Sources)
	if len(sources) > 0 {
		printSection(w, "Sources", color)
		for _, s := range sources {
			fmt.Fprintf(w, "  %s %-11s | %s | %s\n", sourceLabel(s.Category, color), position(s.Line, s.Col), s.Name, clip(s.Snippet))
		}
		fmt.Fprintln(w)
	}
}

// PrintSummary prints the totals of a run. With results, it also lists the
// per-target counts (the summary view).
func PrintSummary(w io.Writer, s Summary, color bool) {
	printSection(w, "Summary", color)
	fmt.Fprintf(w, "  Scanned %s · %d with findings · %s · %s\n", scanned(s), s.WithFindings, plural(s.Sources, "source"), plural(s.Sinks, "sink"))
	if s.Failed > 0 {
		fmt.Fprintf(w, "  %s\n", paint(Yellow, fmt.Sprintf("%d targets failed", s.Failed), color))
	}

	if len(s.Targets) == 0 {
		if s.WithFindings == 0 {
			fmt.Fprintln(w, "  No sources or sinks found.")
		}
		return
	}
	fmt.Fprintln(w)
	width := len("Target")
	for _, t := range s.Targets {
		if n := utf8.RuneCountInString(t.Target); n > width {
			width = n
		}
	}
	fmt.Fprintf(w, "  %6s  %7s  %-*s\n", "Sinks", "Sources", width, "Target")
	for _, t := range s.Targets {
		fmt.Fprintf(w, "  %6d  %7d  %s\n", t.Sinks, t.Sources, t.Target)
	}
}

func printSection(w io.Writer, title string, color bool) {
	fmt.Fprintf(w, "%s\n", paint(Bold, "▸ "+title, color))
	fmt.Fprintln(w, strings.Repeat("─", lineWidth))
}

// labelWidth is the column the labels are padded to, so that positions line
// up in the text report.
const labelWidth = 14

func sinkLabel(cat string, color bool) string {
	switch cat {
	case "Navigation", "Execution":
		return paint(Red, padLabel(cat), color)
	case "DOM", "WebComponents":
		return paint(Yellow, padLabel(cat), color)
	}
	return paint(Dim, padLabel(cat), color)
}

func sourceLabel(cat string, color bool) string {
	if cat == "Storage" {
		return paint(Dim, padLabel(cat), color)
	}
	return paint(Yellow, padLabel(cat), color)
}

// padLabel right-pads "[cat]" with spaces. The padding is inside the painted
// string, so the escape codes do not disturb the column widths.
func padLabel(cat string) string {
	plain := "[" + cat + "]"
	if n := utf8.RuneCountInString(plain); n < labelWidth {
		return plain + strings.Repeat(" ", labelWidth-n)
	}
	return plain
}

func position(line, col int) string {
	return strconv.Itoa(line) + ":" + strconv.Itoa(col)
}

func scanned(s Summary) string {
	switch {
	case s.URLs == 0:
		return plural(s.Files, "file")
	case s.Files == 0:
		return fmt.Sprintf("%d URL%s", s.URLs, pluralSuffix(s.URLs))
	}
	return fmt.Sprintf("%s and %s", plural(s.Files, "file"), fmt.Sprintf("%d URL%s", s.URLs, pluralSuffix(s.URLs)))
}

func plural(n int, noun string) string {
	return fmt.Sprintf("%d %s%s", n, noun, pluralSuffix(n))
}

func pluralSuffix(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func count(label string, n int, c string, color bool) string {
	return paint(Bold, label, color) + ": " + paint(c, strconv.Itoa(n), color)
}

// paint wraps s in the ANSI code c, unless color is off.
func paint(c, s string, color bool) string {
	if !color || s == "" {
		return s
	}
	return c + s + Reset
}

// clip shortens a snippet for the text output without splitting a character.
func clip(s string) string {
	if utf8.RuneCountInString(s) <= maxCodeRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxCodeRunes]) + "…"
}
