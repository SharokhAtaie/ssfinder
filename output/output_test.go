package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/SharokhAtaie/ssfinder/analysis"
)

func sample() []*analysis.Result {
	return []*analysis.Result{
		{
			Target: "b.js",
			Sources: []analysis.Source{
				{Name: "URLSearchParams", Description: "URL params", Line: 4, Col: 15, Category: "URL", Snippet: "const p = new URLSearchParams();"},
			},
			Sinks: []analysis.Sink{
				{Name: "document.write", Description: "document.write", Line: 3, Col: 1, Category: "DOM", Snippet: "document.write(x);"},
				{Name: "location.href =", Description: "URL redirect", Line: 2, Col: 1, Category: "Navigation", Snippet: "location.href = u;"},
			},
		},
		{
			Target:  "a.js",
			Sources: []analysis.Source{},
			Sinks: []analysis.Sink{
				{Name: "jQuery.html()", Description: "jQuery .html()", Line: 7, Col: 1, Category: "jQuery", Snippet: "$('#x').html(h);"},
			},
		},
	}
}

func TestPrintResultText(t *testing.T) {
	var buf bytes.Buffer
	PrintResult(&buf, sample()[0], false)
	out := buf.String()

	for _, want := range []string{
		"b.js", "Sources: 1", "Sinks: 2", "▸ Sinks", "▸ Sources",
		"URLSearchParams", "location.href =", "document.write",
		"[URL]          4:15", "[Navigation]   2:1", "[DOM]          3:1",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output should contain %q in:\n%s", want, out)
		}
	}
	if strings.ContainsAny(out, "\033") {
		t.Errorf("color=false output must not contain ANSI escapes")
	}
	// Sinks are grouped by severity: Navigation before DOM.
	if strings.Index(out, "location.href") > strings.Index(out, "document.write") {
		t.Errorf("Navigation sinks should be listed before DOM sinks:\n%s", out)
	}
}

func TestPrintResultColor(t *testing.T) {
	var plain, colored bytes.Buffer
	PrintResult(&plain, sample()[0], false)
	PrintResult(&colored, sample()[0], true)
	if strings.ContainsAny(plain.String(), "\033") {
		t.Errorf("color=false output must not contain ANSI escapes")
	}
	if !strings.Contains(colored.String(), Red+"[Navigation]  "+Reset) {
		t.Errorf("color=true output should color the Navigation label")
	}
}

func TestPrintResultClipsLongSnippets(t *testing.T) {
	r := &analysis.Result{
		Target: "min.js",
		Sinks:  []analysis.Sink{{Name: "window.open", Category: "Navigation", Line: 1, Col: 1, Snippet: strings.Repeat("é", maxCodeRunes+50)}},
	}
	var buf bytes.Buffer
	PrintResult(&buf, r, false)
	if n := strings.Count(buf.String(), "é"); n != maxCodeRunes {
		t.Errorf("snippet should be clipped to %d runes, got %d", maxCodeRunes, n)
	}
}

func TestPrintSummary(t *testing.T) {
	var buf bytes.Buffer
	s := Summary{Files: 6, URLs: 2, WithFindings: 3, Sources: 5, Sinks: 11}
	PrintSummary(&buf, s, false)
	out := buf.String()
	for _, want := range []string{"▸ Summary", "6 files and 2 URLs", "3 with findings", "5 sources", "11 sinks"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary %q should contain %q", out, want)
		}
	}

	buf.Reset()
	PrintSummary(&buf, Summary{Files: 1}, false)
	if !strings.Contains(buf.String(), "No sources or sinks found.") {
		t.Errorf("a run without findings should say so: %s", buf.String())
	}
}

func TestPrintSummaryWithCounts(t *testing.T) {
	s := Summarize(sample(), 2, 0, nil).WithCounts(sample())
	var buf bytes.Buffer
	PrintSummary(&buf, s, false)
	out := buf.String()
	// Most findings first: b.js has 3, a.js has 1.
	bi, ai := strings.Index(out, "b.js"), strings.Index(out, "a.js")
	if bi < 0 || ai < 0 || bi > ai {
		t.Errorf("targets should be listed most findings first:\n%s", out)
	}
	if !strings.Contains(out, "Target") || !strings.Contains(out, "Sinks") || !strings.Contains(out, "Sources") {
		t.Errorf("summary table header missing:\n%s", out)
	}
}

func TestSummarize(t *testing.T) {
	errs := []Error{{Target: "x.js", Error: "boom"}}
	s := Summarize(sample(), 4, 2, errs)
	if s.Files != 4 || s.URLs != 2 || s.Failed != 1 || s.WithFindings != 2 || s.Sources != 1 || s.Sinks != 3 {
		t.Errorf("summary wrong: %+v", s)
	}
	if len(s.Errors) != 1 || s.Errors[0].Target != "x.js" {
		t.Errorf("errors wrong: %+v", s.Errors)
	}

	many := make([]Error, maxJSONErrors+7)
	for i := range many {
		many[i] = Error{Target: "t", Error: "e"}
	}
	s = Summarize(nil, 0, 0, many)
	if len(s.Errors) != maxJSONErrors || s.ErrorsOmitted != 7 {
		t.Errorf("errors should be capped at %d with the rest counted: %+v", maxJSONErrors, s)
	}
}

func TestNewDocument(t *testing.T) {
	results := append(sample(), &analysis.Result{Target: "c.js"})
	doc := NewDocument(results, Summarize(results, 3, 0, nil))

	var buf bytes.Buffer
	if err := WriteJSON(&buf, doc); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	out := buf.Bytes()

	var parsed struct {
		Summary struct {
			Files        int `json:"files"`
			WithFindings int `json:"with_findings"`
			Sources      int `json:"sources"`
			Sinks        int `json:"sinks"`
		} `json:"summary"`
		Results []struct {
			Target  string `json:"target"`
			Sources []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Line        int    `json:"line"`
				Col         int    `json:"col"`
				Code        string `json:"code"`
				Severity    string `json:"severity"`
			} `json:"sources"`
			Sinks []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
				Severity    string `json:"severity"`
				Line        int    `json:"line"`
				Col         int    `json:"col"`
			} `json:"sinks"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out)
	}

	if parsed.Summary.Files != 3 || parsed.Summary.Sources != 1 || parsed.Summary.Sinks != 3 {
		t.Errorf("summary counts wrong: %+v", parsed.Summary)
	}
	if len(parsed.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(parsed.Results))
	}
	// Results keep the order given by the caller.
	if parsed.Results[0].Target != "b.js" || parsed.Results[1].Target != "a.js" {
		t.Errorf("results out of order: %q, %q", parsed.Results[0].Target, parsed.Results[1].Target)
	}

	s0 := parsed.Results[0]
	if len(s0.Sources) != 1 {
		t.Fatalf("source missing: %+v", s0)
	}
	src := s0.Sources[0]
	if src.Name != "URLSearchParams" || src.Description != "URL params" || src.Line != 4 || src.Col != 15 || src.Code == "" {
		t.Errorf("source fields wrong: %+v", src)
	}
	if src.Severity != "" {
		t.Errorf("sources must not carry a severity: %+v", src)
	}
	if len(s0.Sinks) != 2 || s0.Sinks[0].Name != "location.href =" || s0.Sinks[0].Severity != "critical" {
		t.Errorf("sinks wrong or not sorted by severity: %+v", s0.Sinks)
	}
	if s1 := parsed.Results[1]; len(s1.Sinks) != 1 || s1.Sinks[0].Severity != "medium" {
		t.Errorf("jQuery sink severity wrong: %+v", s1.Sinks)
	}

	// An agent pipes this: one compact line, no HTML or ANSI escaping.
	if n := bytes.Count(out, []byte("\n")); n != 1 {
		t.Errorf("JSON should be one compact line, got %d newlines", n)
	}
	if bytes.Contains(out, []byte("\\u003c")) || bytes.Contains(out, []byte("\\u0026")) {
		t.Errorf("JSON must not HTML-escape (<, &, >): %s", out)
	}
	if bytes.ContainsAny(out, "\033") {
		t.Errorf("JSON must not contain ANSI escapes")
	}
}

func TestNewDocumentNoHTMLescaping(t *testing.T) {
	results := []*analysis.Result{{
		Target: "esc.js",
		Sinks:  []analysis.Sink{{Name: "location.href =", Line: 2, Col: 15, Category: "Navigation", Snippet: "if (a && b) { location.href = s; }"}},
	}}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, NewDocument(results, Summarize(results, 1, 0, nil))); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if !strings.Contains(buf.String(), "a && b") {
		t.Errorf("snippets must not be HTML-escaped: %s", buf.String())
	}
}

func TestNewDocumentEmptyLists(t *testing.T) {
	results := []*analysis.Result{{Target: "clean.js", Sources: []analysis.Source{}, Sinks: []analysis.Sink{}}}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, NewDocument(results, Summarize(results, 1, 0, nil))); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if !strings.Contains(buf.String(), `"sources":[]`) || !strings.Contains(buf.String(), `"sinks":[]`) {
		t.Errorf("empty finding lists should encode as [], not null: %s", buf.String())
	}
}

func TestSummaryDocumentHasNoResults(t *testing.T) {
	results := sample()
	doc := SummaryDocument{Summary: Summarize(results, 2, 0, nil).WithCounts(results)}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, doc); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, `"results"`) {
		t.Errorf("summary output must not carry results: %s", out)
	}
	if !strings.Contains(out, `"targets"`) || !strings.Contains(out, `"b.js"`) {
		t.Errorf("summary output should list per-target counts: %s", out)
	}
}

func TestSinkSeverity(t *testing.T) {
	tests := map[string]string{
		"Navigation": "critical",
		"Execution":  "critical",
		"DOM":        "high",
		"React":      "medium",
		"jQuery":     "medium",
		"Unknown":    "low",
		"":           "low",
	}
	for cat, want := range tests {
		if got := SinkSeverity(cat); got != want {
			t.Errorf("SinkSeverity(%q) = %q, want %q", cat, got, want)
		}
	}
}

func TestCategoryOrder(t *testing.T) {
	if order, ok := sinkCategoryOrder["Navigation"]; !ok || order != 0 {
		t.Error("Navigation should have highest priority (order 0)")
	}
	for _, cat := range []string{"Execution", "DOM", "React", "Vue", "Angular", "jQuery"} {
		if _, ok := sinkCategoryOrder[cat]; !ok {
			t.Errorf("missing sink category: %s", cat)
		}
	}
	if order, ok := sourceCategoryOrder["URL"]; !ok || order != 0 {
		t.Error("URL should have highest priority (order 0)")
	}
	for _, cat := range []string{"React", "Router", "Svelte", "Message", "Storage"} {
		if _, ok := sourceCategoryOrder[cat]; !ok {
			t.Errorf("missing source category: %s", cat)
		}
	}
}

func TestSorting(t *testing.T) {
	sinks := []analysis.Sink{
		{Name: "b", Category: "DOM", Line: 9},
		{Name: "a", Category: "Navigation", Line: 5},
		{Name: "c", Category: "jQuery", Line: 1},
		{Name: "d", Category: "Navigation", Line: 2},
	}
	got := sortedSinks(sinks)
	want := []string{"d", "a", "b", "c"}
	for i, name := range want {
		if got[i].Name != name {
			t.Errorf("sink order = %v, want %v", names(got), want)
			break
		}
	}

	sources := []analysis.Source{
		{Name: "port.onmessage", Category: "Message", Line: 3},
		{Name: "URLSearchParams", Category: "URL", Line: 8},
	}
	gotS := sortedSources(sources)
	if gotS[0].Category != "URL" || gotS[1].Category != "Message" {
		t.Errorf("sources not ordered by category priority: %+v", gotS)
	}
}

func names(s []analysis.Sink) []string {
	out := make([]string, len(s))
	for i := range s {
		out[i] = s[i].Name
	}
	return out
}

func TestClip(t *testing.T) {
	if got := clip("hello"); got != "hello" {
		t.Errorf("clip(short) = %q", got)
	}
	long := strings.Repeat("a", maxCodeRunes+10)
	got := clip(long)
	if n := len([]rune(got)); n != maxCodeRunes+1 {
		t.Errorf("clip(long) has %d runes, want %d", n, maxCodeRunes+1)
	}
	if !strings.HasSuffix(got, "…") {
		t.Errorf("clipped string should end with …: %q", got)
	}
}

func TestPluralAndScanned(t *testing.T) {
	tests := []struct {
		s    Summary
		want string
	}{
		{Summary{Files: 1}, "1 file"},
		{Summary{Files: 2}, "2 files"},
		{Summary{URLs: 1}, "1 URL"},
		{Summary{URLs: 3}, "3 URLs"},
		{Summary{Files: 2, URLs: 1}, "2 files and 1 URL"},
	}
	for _, tt := range tests {
		if got := scanned(tt.s); got != tt.want {
			t.Errorf("scanned(%+v) = %q, want %q", tt.s, got, tt.want)
		}
	}
}

func TestPaint(t *testing.T) {
	if got := paint(Red, "x", false); got != "x" {
		t.Errorf("paint with color off = %q, want x", got)
	}
	if got := paint(Red, "x", true); got != Red+"x"+Reset {
		t.Errorf("paint with color on = %q", got)
	}
	if got := paint(Red, "", true); got != "" {
		t.Errorf("paint of empty text = %q, want empty", got)
	}
}
