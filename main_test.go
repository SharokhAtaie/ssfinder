package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The CLI is tested end to end through the built binary, so flag handling,
// exit codes, and output bytes are covered as an agent sees them.
var binPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "ssfinder-bin-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binPath = filepath.Join(dir, "ssfinder")
	build := exec.Command("go", "build", "-o", binPath, ".")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "go build:", err)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// runCLI invokes the binary with args and stdin and returns combined output
// and the exit code.
func runCLI(t *testing.T, stdin string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(binPath, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	} else if err != nil {
		t.Fatalf("run %v: %v", args, err)
	}
	return out.String(), code
}

// writeFiles creates name -> content files in a fresh dir and returns it.
func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// resultDoc mirrors the JSON output.
type resultDoc struct {
	Summary struct {
		Files        int `json:"files"`
		URLs         int `json:"urls"`
		Failed       int `json:"failed"`
		WithFindings int `json:"with_findings"`
		Sources      int `json:"sources"`
		Sinks        int `json:"sinks"`
		Errors       []struct {
			Target string `json:"target"`
			Error  string `json:"error"`
		} `json:"errors"`
		Targets []struct {
			Target  string `json:"target"`
			Sources int    `json:"sources"`
			Sinks   int    `json:"sinks"`
		} `json:"targets"`
	} `json:"summary"`
	Results []struct {
		Target  string `json:"target"`
		Note    string `json:"note"`
		Sources []struct {
			Name string `json:"name"`
			Line int    `json:"line"`
			Col  int    `json:"col"`
			Code string `json:"code"`
		} `json:"sources"`
		Sinks []struct {
			Name     string `json:"name"`
			Severity string `json:"severity"`
			Line     int    `json:"line"`
			Col      int    `json:"col"`
			Code     string `json:"code"`
		} `json:"sinks"`
	} `json:"results"`
}

func decode(t *testing.T, out string) resultDoc {
	t.Helper()
	var doc resultDoc
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	return doc
}

func TestCLIExitCodes(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"app.js":   "window.open(u);\n",
		"clean.js": "console.log('nothing');\n",
	})

	if out, code := runCLI(t, "", "-f", filepath.Join(dir, "app.js"), "-json"); code != 0 {
		t.Errorf("findings should exit 0, got %d: %s", code, out)
	}
	// A clean scan is a successful scan: agents must not see a failure.
	if out, code := runCLI(t, "", "-f", filepath.Join(dir, "clean.js"), "-json"); code != 0 {
		t.Errorf("no findings should still exit 0, got %d: %s", code, out)
	}
	if out, code := runCLI(t, "", "-f", filepath.Join(dir, "missing.js"), "-json"); code != 1 {
		t.Errorf("missing file should exit 1, got %d: %s", code, out)
	}
	if out, code := runCLI(t, "", "-f", filepath.Join(dir, "app.js"), "--nope"); code != 2 {
		t.Errorf("unknown flag should exit 2, got %d: %s", code, out)
	}
	if out, code := runCLI(t, "", "app.js"); code != 2 {
		t.Errorf("a bare positional argument should exit 2, got %d: %s", code, out)
	}
	if _, code := runCLI(t, "", "-h"); code != 0 {
		t.Errorf("-h should exit 0, got %d", code)
	}
}

func TestCLIJSONReport(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"app.js": "const p = new URLSearchParams(location.search);\nwindow.open(p.get('u'));\ndocument.write(p.get('x'));\n",
	})
	out, code := runCLI(t, "", "-f", filepath.Join(dir, "app.js"), "-json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	doc := decode(t, out)

	if doc.Summary.Files != 1 || doc.Summary.WithFindings != 1 || doc.Summary.Sources != 2 || doc.Summary.Sinks != 2 {
		t.Errorf("summary wrong: %+v", doc.Summary)
	}
	if len(doc.Results) != 1 {
		t.Fatalf("expected 1 result: %s", out)
	}
	r := doc.Results[0]

	if len(r.Sources) != 2 || r.Sources[0].Name != "URLSearchParams" || r.Sources[0].Line != 1 || r.Sources[0].Col != 15 ||
		r.Sources[1].Name != "location.search" || r.Sources[1].Line != 1 || r.Sources[1].Col != 31 {
		t.Errorf("sources wrong: %+v", r.Sources)
	}
	// Sinks grouped by severity: Navigation before DOM, each with position.
	if len(r.Sinks) != 2 || r.Sinks[0].Name != "window.open" || r.Sinks[0].Line != 2 || r.Sinks[0].Col != 1 || r.Sinks[0].Severity != "critical" {
		t.Errorf("sinks wrong: %+v", r.Sinks)
	}
	if r.Sinks[1].Name != "document.write" || r.Sinks[1].Severity != "high" {
		t.Errorf("DOM sink wrong: %+v", r.Sinks[1])
	}
}

func TestCLIPositionsMatchFilesOnDisk(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"src/app.js":  "const p = new URLSearchParams(location.search);\nelement.src = p.get('u');\ndocument.write(p.get('x'));\n",
		"lib/dep.js":  "console.log('clean');\n",
		"readme.txt":  "window.open is text, not code;\n",
		"vendor/x.ts": "const id = route.params.id;\n",
	})
	out, code := runCLI(t, "", "-f", dir, "-json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	doc := decode(t, out)

	// Default extensions are js, mjs, cjs: readme.txt is not code and
	// vendor/x.ts is only scanned when -ext asks for it.
	if doc.Summary.Files != 2 {
		t.Errorf("files scanned = %d, want 2 (app.js, dep.js)", doc.Summary.Files)
	}
	if doc.Summary.WithFindings != 1 {
		t.Errorf("with_findings = %d, want 1", doc.Summary.WithFindings)
	}

	// -ext adds extensions; the .ts finding is then reported too.
	out, code = runCLI(t, "", "-f", dir, "-json", "-ext", "js,ts")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	withTS := decode(t, out)
	if withTS.Summary.Files != 3 || withTS.Summary.WithFindings != 2 {
		t.Errorf("-ext js,ts should scan 3 files with 2 finding files: %+v", withTS.Summary)
	}

	for _, r := range doc.Results {
		raw, err := os.ReadFile(r.Target)
		if err != nil {
			t.Fatalf("target not readable: %v", err)
		}
		lines := strings.Split(string(raw), "\n")
		check := func(kind string, line, col int) {
			if line < 1 || line > len(lines) {
				t.Errorf("%s: %s line %d out of range (%d lines)", r.Target, kind, line, len(lines))
				return
			}
			text := lines[line-1]
			if col < 1 || col > len(text)+1 {
				t.Errorf("%s: %s col %d outside line %q", r.Target, kind, col, text)
			}
			switch kind {
			case "source":
				if !strings.Contains(text, "URLSearchParams") && !strings.Contains(text, "route.params") {
					t.Errorf("%s line %d = %q, want the reported source there", r.Target, line, text)
				}
			case "sink":
				if !strings.Contains(text, "document.write") {
					t.Errorf("%s line %d = %q, want the reported sink there", r.Target, line, text)
				}
			}
		}
		for _, s := range r.Sources {
			check("source", s.Line, s.Col)
		}
		for _, s := range r.Sinks {
			check("sink", s.Line, s.Col)
		}
	}
}

func TestCLIDeterministicOutput(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"z.js":  "window.open(a);\n",
		"m.js":  "document.write(b);\n",
		"a.js":  "location.href = c;\n",
		"b.mjs": "document.write(d);\n",
	})

	first, _ := runCLI(t, "", "-f", dir, "-json")
	for i := 0; i < 3; i++ {
		again, _ := runCLI(t, "", "-f", dir, "-json")
		if first != again {
			t.Fatalf("output not deterministic between runs:\n%s\n---\n%s", first, again)
		}
	}
	doc := decode(t, first)
	if len(doc.Results) != 4 {
		t.Fatalf("expected 4 results, got %d", len(doc.Results))
	}
	// filepath.WalkDir visits entries in lexical order, so results are stable.
	if !strings.HasSuffix(doc.Results[0].Target, "a.js") || !strings.HasSuffix(doc.Results[3].Target, "z.js") {
		t.Errorf("results should be in path order, got first %q last %q", doc.Results[0].Target, doc.Results[3].Target)
	}
}

func TestCLIJSONIsAgentFriendly(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"esc.js": "if (a && b) { location.href = s; }\n",
	})

	out, _ := runCLI(t, "", "-f", filepath.Join(dir, "esc.js"), "-json")
	if n := strings.Count(out, "\n"); n != 1 {
		t.Errorf("JSON must be one compact line, got %d newlines: %q", n, out)
	}
	if strings.Contains(out, `\u0026`) || strings.Contains(out, `\u003c`) {
		t.Errorf("JSON must not HTML-escape: %s", out)
	}
	if !strings.Contains(out, "a && b") {
		t.Errorf("snippet should keep raw &&: %s", out)
	}
	if !strings.Contains(out, `"severity":"critical"`) {
		t.Errorf("sinks should carry a severity: %s", out)
	}

	// Piped text output: no ANSI escapes, and nothing on stderr in JSON mode.
	textOut, _ := runCLI(t, "", "-f", filepath.Join(dir, "esc.js"))
	if strings.ContainsAny(textOut, "\033") {
		t.Errorf("piped text output must not contain ANSI escapes: %q", textOut)
	}
}

func TestCLISummaryExcludeContext(t *testing.T) {
	long := strings.Repeat("x", 300) + ";window.open(u);" + strings.Repeat("y", 300) + "\n"
	dir := writeFiles(t, map[string]string{
		"a.js":        long,
		"skip/b.js":   "document.write(z);\n",
		"skip2/c.mjs": "location.href = w;\n",
	})

	out, code := runCLI(t, "", "-f", dir, "-json", "-summary")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	doc := decode(t, out)
	if strings.Contains(out, `"results"`) {
		t.Errorf("-summary must omit results: %s", out)
	}
	if doc.Summary.Files != 3 {
		t.Errorf("-summary files = %d, want 3", doc.Summary.Files)
	}
	// Per-target counts, most findings first.
	if len(doc.Summary.Targets) != 3 || !strings.HasSuffix(doc.Summary.Targets[0].Target, "a.js") {
		t.Errorf("summary.targets wrong: %+v", doc.Summary.Targets)
	}

	// -exclude matches a whole path segment name exactly: "skip" drops
	// skip/b.js but not skip2/c.mjs.
	out, _ = runCLI(t, "", "-f", dir, "-json", "-summary", "-exclude", "skip")
	if got := decode(t, out).Summary.Files; got != 2 {
		t.Errorf("-exclude skip should leave a.js and skip2/c.mjs, got %d files", got)
	}
	out, _ = runCLI(t, "", "-f", dir, "-json", "-summary", "-exclude", "skip,skip2")
	if got := decode(t, out).Summary.Files; got != 1 {
		t.Errorf("-exclude skip,skip2 should leave only a.js, got %d files", got)
	}

	// Long minified line: real position, bounded snippet window.
	out, _ = runCLI(t, "", "-f", filepath.Join(dir, "a.js"), "-json")
	doc = decode(t, out)
	if len(doc.Results) != 1 || len(doc.Results[0].Sinks) != 1 {
		t.Fatalf("expected one sink: %s", out)
	}
	s := doc.Results[0].Sinks[0]
	if s.Line != 1 || s.Col != 302 {
		t.Errorf("sink at %d:%d, want 1:302", s.Line, s.Col)
	}
	if !strings.HasPrefix(s.Code, "…") || !strings.HasSuffix(s.Code, "…") || len(s.Code) > 400 {
		t.Errorf("snippet should be a bounded window with ellipses: %q", s.Code)
	}

	// -ctx widens the window.
	out, _ = runCLI(t, "", "-f", filepath.Join(dir, "a.js"), "-json", "-ctx", "150")
	wide := decode(t, out).Results[0].Sinks[0].Code
	if len(wide) <= len(s.Code) {
		t.Errorf("-ctx 150 should widen the snippet (%d) over the default (%d)", len(wide), len(s.Code))
	}
}

func TestCLIDefaultExcludes(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"app.js":                    "window.open(a);\n",
		"node_modules/pkg/index.js": "window.open(b);\n",
	})
	out, _ := runCLI(t, "", "-f", dir, "-json", "-summary")
	if got := decode(t, out).Summary.Files; got != 1 {
		t.Errorf("node_modules should be skipped by default: files = %d, want 1", got)
	}
	out, _ = runCLI(t, "", "-f", dir, "-json", "-summary", "-exclude", "")
	if got := decode(t, out).Summary.Files; got != 2 {
		t.Errorf("empty -exclude should disable defaults: files = %d, want 2", got)
	}
}

func TestCLIStdinAndListTargets(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"one.js": "window.open(a);\n",
		"two.js": "console.log(1);\n",
	})

	out, code := runCLI(t, filepath.Join(dir, "one.js")+"\n# a comment\n\n", "-json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if doc := decode(t, out); doc.Summary.WithFindings != 1 || doc.Summary.Files != 1 {
		t.Errorf("stdin target not analyzed: %s", out)
	}

	listFile := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(listFile, []byte(filepath.Join(dir, "one.js")+"\n"+filepath.Join(dir, "two.js")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, code = runCLI(t, "", "-l", listFile, "-json", "-summary")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if got := decode(t, out).Summary.Files; got != 2 {
		t.Errorf("list targets should scan 2 files, got %d", got)
	}
}

func TestCLIReportsFailuresInJSON(t *testing.T) {
	dir := writeFiles(t, map[string]string{"ok.js": "window.open(a);\n"})
	listFile := filepath.Join(dir, "targets.txt")
	content := filepath.Join(dir, "ok.js") + "\n" + filepath.Join(dir, "missing.js") + "\n"
	if err := os.WriteFile(listFile, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	out, code := runCLI(t, "", "-l", listFile, "-json")
	if code != 0 {
		t.Fatalf("a partial failure should still exit 0 when something was scanned: %d\n%s", code, out)
	}
	doc := decode(t, out)
	if doc.Summary.Failed != 1 || len(doc.Summary.Errors) != 1 {
		t.Fatalf("failures should be reported in summary.errors: %s", out)
	}
	if !strings.HasSuffix(doc.Summary.Errors[0].Target, "missing.js") {
		t.Errorf("wrong error target: %+v", doc.Summary.Errors[0])
	}
	if doc.Summary.Files != 1 {
		t.Errorf("files = %d, want 1", doc.Summary.Files)
	}
}

func TestCLIRejectsBinaryAndUTF16Files(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "blob.js")
	if err := os.WriteFile(bin, []byte{0x00, 0x01, 0x02, 0x77, 0x69, 0x6e}, 0o644); err != nil {
		t.Fatal(err)
	}
	out, code := runCLI(t, "", "-f", bin, "-json")
	if code != 1 {
		t.Errorf("a binary file should exit 1, got %d: %s", code, out)
	}
	if !strings.Contains(out, "binary") && !strings.Contains(out, "UTF-16") {
		t.Errorf("the reason should be reported: %s", out)
	}
}

func TestCLIHelpIsSelfDocumenting(t *testing.T) {
	out, code := runCLI(t, "", "-h")
	if code != 0 {
		t.Fatalf("-h exit %d", code)
	}
	for _, want := range []string{
		"Usage:", "-json", "-summary", "-ctx", "-exclude", "-ext", "-c, -concurrency",
		"Exit codes:", "line, col", "summary.errors",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("help should document %q", want)
		}
	}
	if strings.ContainsAny(out, "\033") {
		t.Errorf("piped help must not contain ANSI escapes")
	}
}

func TestCLISummaryText(t *testing.T) {
	dir := writeFiles(t, map[string]string{"app.js": "window.open(a);\n"})
	out, code := runCLI(t, "", "-f", dir, "-summary")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if strings.Contains(out, "▸ Target") {
		t.Errorf("-summary should not print per-target findings: %s", out)
	}
	if !strings.Contains(out, "app.js") || !strings.Contains(out, "▸ Summary") {
		t.Errorf("summary should name the target and give totals: %s", out)
	}
}

func TestExcludeMatching(t *testing.T) {
	tests := []struct {
		name    string
		exclude list
		path    string
		isDir   bool
		want    bool
	}{
		{"default dir name", list{"node_modules"}, "app/node_modules/pkg/i.js", false, true},
		{"dir name is exact", list{"skip"}, "app/skip2/c.mjs", false, false},
		{"dir name matches the dir itself", list{"skip"}, "app/skip2", true, false},
		{"glob on file name", list{"*.min.js"}, "app/vendor.min.js", false, true},
		{"glob on dir name", list{"test*"}, "app/tests/x.js", false, true},
		{"file name substring", list{"echarts"}, "app/echarts.min.js", false, true},
		{"path fragment", list{"src/generated"}, "p/src/generated/a.js", false, true},
		{"path fragment ends at file prefix", list{"min/antd"}, "p/min/antd.min.js", false, true},
		{"path fragment whole path", list{"src/gen"}, "src/gen/a.js", false, true},
		{"empty pattern matches nothing", list{""}, "app/a.js", false, false},
		{"no patterns", nil, "app/a.js", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := &options{exclude: tt.exclude}
			if got := o.excluded(tt.path, tt.isDir); got != tt.want {
				t.Errorf("excluded(%q, dir=%v) = %v, want %v", tt.path, tt.isDir, got, tt.want)
			}
		})
	}
}

func TestExtMatching(t *testing.T) {
	o := &options{ext: list{"js", "mjs", ".tsx"}}
	for name, want := range map[string]bool{
		"a.js": true, "a.JS": true, "a.mjs": true, "a.tsx": true,
		"a.ts": false, "a.js.map": false, "a": false,
	} {
		if got := o.hasExt(name); got != want {
			t.Errorf("hasExt(%q) = %v, want %v", name, got, want)
		}
	}
}
