// ssfinder finds DOM XSS sources and sinks in JavaScript files.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/SharokhAtaie/ssfinder/analysis"
	"github.com/SharokhAtaie/ssfinder/functions"
	"github.com/SharokhAtaie/ssfinder/output"
	"github.com/mattn/go-isatty"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	fileutil "github.com/projectdiscovery/utils/file"
)

// Exit codes. A completed scan is a success whether or not it found anything:
// the findings are in the output, and a non-zero code for "nothing found"
// only makes automation treat a clean result as a failure.
const (
	exitOK     = 0 // the scan ran
	exitFailed = 1 // nothing was scanned: bad path, invalid input, every fetch failed
	exitUsage  = 2 // invalid command line
	maxWorkers = 8
	minWorkers = 2
)

const (
	kindFile = "file"
	kindURL  = "url"
)

type options struct {
	url         string
	file        string
	list        string
	output      string
	silent      bool
	jsonOut     bool
	summaryOnly bool
	noColor     bool
	context     int
	concurrency int
	timeout     int
	exclude     list
	ext         list
}

// list is a comma-separated flag value: -ext js,ts sets both, and a later
// occurrence of the same flag replaces it.
type list []string

func (l *list) String() string { return strings.Join(*l, ",") }

// Set replaces the value with the comma-separated parts of v.
func (l *list) Set(v string) error {
	*l = (*l)[:0]
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*l = append(*l, part)
		}
	}
	return nil
}

// target is one thing to analyze: a local file or a remote URL.
type target struct {
	kind string
	spec string
}

// outcome is the result of analyzing one target.
type outcome struct {
	res *analysis.Result
	err error
}

func main() {
	os.Exit(run())
}

func run() int {
	opt, code := parseFlags(os.Args[1:])
	if opt == nil {
		return code
	}

	interactive := isTerminal(os.Stdout)
	color := interactive && !opt.noColor && os.Getenv("NO_COLOR") == ""
	// Diagnostics go to stderr, and stay plain there unless it is a terminal.
	plain := opt.noColor || os.Getenv("NO_COLOR") != "" || !isTerminal(os.Stderr)
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(plain))

	if opt.url == "" && opt.list == "" && opt.file == "" && !hasStdin() {
		printHelp(os.Stdout, interactive)
		return exitOK
	}
	if interactive && !opt.silent && !opt.jsonOut {
		printBanner(os.Stdout)
	}

	c := &collector{opt: opt, seen: map[string]bool{}}
	c.collect()
	outcomes := scan(c.targets, opt)

	var (
		results []*analysis.Result
		files   int
		urls    int
	)
	for i, o := range outcomes {
		switch {
		case o.err != nil:
			c.addError(c.targets[i].spec, o.err)
		case c.targets[i].kind == kindURL:
			urls++
		default:
			files++
		}
		if o.res != nil && o.res.HasFindings() {
			results = append(results, o.res)
		}
	}

	var outFile io.WriteCloser
	if opt.output != "" {
		f, err := os.Create(opt.output)
		if err != nil {
			gologger.Error().Msgf("can't create output file %s: %v", opt.output, err)
			return exitFailed
		}
		defer f.Close()
		outFile = f
	}

	if opt.jsonOut {
		// Everything an automation needs is in the document, failures
		// included, so stderr stays empty.
		summary := output.Summarize(results, files, urls, c.errs)
		var doc any
		if opt.summaryOnly {
			doc = output.SummaryDocument{Summary: summary.WithCounts(results)}
		} else {
			doc = output.NewDocument(results, summary)
		}
		if err := output.WriteJSON(os.Stdout, doc); err != nil {
			gologger.Error().Msgf("can't write output: %v", err)
			return exitFailed
		}
		if outFile != nil {
			_ = output.WriteJSON(outFile, doc)
		}
	} else {
		for _, e := range c.errs {
			gologger.Error().Msgf("%s: %s", e.Target, e.Error)
		}
		if !opt.summaryOnly {
			for _, r := range results {
				output.PrintResult(os.Stdout, r, color)
			}
		}
		summary := output.Summarize(results, files, urls, nil)
		if opt.summaryOnly {
			summary = summary.WithCounts(results)
		}
		output.PrintSummary(os.Stdout, summary, color)
		if outFile != nil {
			if !opt.summaryOnly {
				for _, r := range results {
					output.PrintResult(outFile, r, false)
				}
			}
			output.PrintSummary(outFile, summary, false)
		}
	}

	if files+urls == 0 {
		return exitFailed
	}
	return exitOK
}

// parseFlags parses args. It returns nil options with exitOK for -h and with
// exitUsage for an invalid command line.
func parseFlags(args []string) (*options, int) {
	opt := &options{exclude: list{"node_modules"}, ext: list{"js", "mjs", "cjs"}}

	// flag.FlagSet is used directly: goflags' Parse writes a config file into
	// the user's config directory and merges it back on later runs, which would
	// make results depend on machine state.
	set := flag.NewFlagSet("ssfinder", flag.ContinueOnError)
	set.SetOutput(io.Discard) // the error is reported below, once
	set.Usage = func() {}

	set.StringVar(&opt.url, "url", "", "")
	set.StringVar(&opt.url, "u", "", "")
	set.StringVar(&opt.file, "file", "", "")
	set.StringVar(&opt.file, "f", "", "")
	set.StringVar(&opt.list, "list", "", "")
	set.StringVar(&opt.list, "l", "", "")
	set.Var(&opt.exclude, "exclude", "")
	set.Var(&opt.ext, "ext", "")
	set.IntVar(&opt.timeout, "timeout", int(functions.DefaultTimeout/time.Second), "")
	set.IntVar(&opt.concurrency, "concurrency", 0, "")
	set.IntVar(&opt.concurrency, "c", 0, "")
	set.IntVar(&opt.context, "ctx", analysis.DefaultContext, "")
	set.BoolVar(&opt.jsonOut, "json", false, "")
	set.BoolVar(&opt.summaryOnly, "summary", false, "")
	set.StringVar(&opt.output, "output", "", "")
	set.StringVar(&opt.output, "o", "", "")
	set.BoolVar(&opt.silent, "silent", false, "")
	set.BoolVar(&opt.noColor, "nc", false, "")
	set.BoolVar(&opt.noColor, "no-color", false, "")

	err := set.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		printHelp(os.Stdout, isTerminal(os.Stdout))
		return nil, exitOK
	case err != nil:
		fmt.Fprintf(os.Stderr, "%v\nRun 'ssfinder -h' for usage.\n", err)
		return nil, exitUsage
	}
	if extra := set.Args(); len(extra) > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q: pass targets with -f <file|dir> or -u <url>\nRun 'ssfinder -h' for usage.\n", strings.Join(extra, " "))
		return nil, exitUsage
	}
	return opt, exitOK
}

// collector gathers the targets to scan and the inputs that turned out to be
// invalid.
type collector struct {
	opt     *options
	seen    map[string]bool
	targets []target
	errs    []output.Error
}

func (c *collector) addError(spec string, err error) {
	c.errs = append(c.errs, output.Error{Target: spec, Error: reason(err)})
}

func (c *collector) addTarget(kind, spec string) {
	if !c.seen[spec] {
		c.seen[spec] = true
		c.targets = append(c.targets, target{kind: kind, spec: spec})
	}
}

// collect reads the inputs, in the order -f, -u, -l, stdin.
func (c *collector) collect() {
	if c.opt.file != "" {
		c.addSpec(c.opt.file)
	}
	if c.opt.url != "" {
		if functions.IsValidURL(c.opt.url) {
			c.addTarget(kindURL, c.opt.url)
		} else {
			c.addError(c.opt.url, errors.New("not an http(s) URL"))
		}
	}
	if c.opt.list != "" {
		b, err := os.ReadFile(c.opt.list)
		if err != nil {
			c.addError(c.opt.list, err)
		} else {
			c.addList(string(b))
		}
	}
	if hasStdin() {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			c.addError("stdin", err)
		} else {
			c.addList(string(b))
		}
	}
}

// addSpec accepts one input: a URL, or a path to a file or directory.
func (c *collector) addSpec(spec string) {
	if functions.IsValidURL(spec) {
		c.addTarget(kindURL, spec)
		return
	}
	info, err := os.Stat(spec)
	switch {
	case err != nil:
		c.addError(spec, err)
	case info.IsDir():
		c.addDir(spec)
	case info.Mode().IsRegular():
		c.addTarget(kindFile, spec)
	default:
		c.addError(spec, errors.New("not a regular file"))
	}
}

// addList parses the contents of -l or stdin: one URL or path per line, with
// blank lines and lines starting with # ignored.
func (c *collector) addList(text string) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		c.addSpec(line)
	}
}

// addDir adds the matching files under root. An unreadable entry is reported
// and skipped instead of aborting the walk.
func (c *collector) addDir(root string) {
	before := len(c.targets)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == fs.SkipDir {
			return fs.SkipDir // WalkDir's confirmation call before it skips a directory
		}
		if err != nil {
			c.addError(p, err)
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p != root && c.opt.excluded(p, d.IsDir()) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() || !c.opt.hasExt(d.Name()) {
			return nil
		}
		if !d.Type().IsRegular() {
			// Follow symlinks, as a file passed directly would be.
			if info, err := os.Stat(p); err != nil || !info.Mode().IsRegular() {
				return nil
			}
		}
		c.addTarget(kindFile, p)
		return nil
	})
	if err != nil {
		c.addError(root, err)
	}
	if len(c.targets) == before {
		c.addError(root, errors.New("no JavaScript files found"))
	}
}

// excluded reports whether path matches an -exclude pattern. A pattern
// containing a slash is matched against the whole path ("src/generated").
// Any other pattern matches a directory name exactly or as a glob, so
// "vendor" skips vendor/lib/x.js while "skip" leaves skip2/ alone. For a
// file, the pattern also matches a substring of its name, so "echarts"
// skips echarts.min.js.
func (o *options) excluded(path string, isDir bool) bool {
	path = filepath.ToSlash(path)
	base := path[strings.LastIndexByte(path, '/')+1:]
	for _, pat := range o.exclude {
		pat = strings.TrimSpace(filepath.ToSlash(pat))
		switch {
		case pat == "":
		case strings.Contains(pat, "/"):
			if hasPathFragment(path, pat, isDir) {
				return true
			}
		case isDir:
			if base == pat || matchGlob(pat, base) || hasDirNamed(path, pat) {
				return true
			}
		default:
			// A file: the pattern may be a name or glob, or any part of the
			// file name ("echarts" for echarts.min.js), and it also applies
			// to the directories above the file.
			if strings.Contains(base, pat) || matchGlob(pat, base) || hasDirNamed(path, pat) {
				return true
			}
		}
	}
	return false
}

// hasPathFragment reports whether the slash-separated fragment appears in
// path at segment boundaries. For a file the last fragment segment may also
// be the start of the file name, so "min/antd" skips min/antd.min.js.
func hasPathFragment(path, frag string, isDir bool) bool {
	frags := strings.Split(strings.Trim(frag, "/"), "/")
	segs := strings.Split(path, "/")

	// The last path segment is the file name; matching it as a whole is
	// handled elsewhere, so a fragment may only start the name.
	for start := 0; start+len(frags) <= len(segs); start++ {
		if !hasFragmentAt(segs, start, frags, !isDir) {
			continue
		}
		return true
	}
	return false
}

// hasFragmentAt reports whether frags matches segs starting at start, with
// every segment equal except that the last one may also be a prefix when
// allowNamePrefix is set and it is the final path segment.
func hasFragmentAt(segs []string, start int, frags []string, allowNamePrefix bool) bool {
	for i, f := range frags {
		seg := segs[start+i]
		if seg == f {
			continue
		}
		lastFrag := i == len(frags)-1
		lastSeg := start+i == len(segs)-1
		if !(lastFrag && lastSeg && allowNamePrefix && strings.HasPrefix(seg, f)) {
			return false
		}
	}
	return true
}

// hasDirNamed reports whether a directory leading to path matches the given
// name, exactly or as a glob.
func hasDirNamed(path, name string) bool {
	segs := strings.Split(path, "/")
	for _, seg := range segs[:len(segs)-1] {
		if seg == name || matchGlob(name, seg) {
			return true
		}
	}
	return false
}

func matchGlob(pat, name string) bool {
	ok, err := filepath.Match(pat, name)
	return err == nil && ok
}

// hasExt reports whether name has one of the -ext extensions.
func (o *options) hasExt(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	for _, e := range o.ext {
		if ext == "."+strings.ToLower(strings.TrimPrefix(strings.TrimSpace(e), ".")) {
			return true
		}
	}
	return false
}

// scan analyzes the targets with a pool of workers and returns one outcome
// per target, in the same order.
func scan(targets []target, opt *options) []outcome {
	workers := opt.concurrency
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	workers = min(max(workers, minWorkers), maxWorkers)

	outcomes := make([]outcome, len(targets))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				outcomes[i] = analyze(targets[i], opt)
			}
		}()
	}
	for i := range targets {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return outcomes
}

func analyze(t target, opt *options) outcome {
	opts := analysis.Options{Context: opt.context}
	switch t.kind {
	case kindFile:
		raw, err := os.ReadFile(t.spec)
		if err != nil {
			return outcome{err: err}
		}
		code, err := functions.Text(raw)
		if err != nil {
			return outcome{err: err}
		}
		return outcome{res: analysis.RunWithOptions(code, t.spec, opts)}
	case kindURL:
		code, err := functions.Get(t.spec, time.Duration(opt.timeout)*time.Second)
		if err != nil {
			return outcome{err: err}
		}
		// A 200 response can still be an HTML page (a login redirect, an
		// error page), and scanning it as JS would report a clean file.
		if functions.LooksLikeHTML(code) {
			return outcome{err: errors.New("response is an HTML page, not a JavaScript file")}
		}
		return outcome{res: analysis.RunWithOptions(code, t.spec, opts)}
	}
	return outcome{err: fmt.Errorf("unknown target kind %q", t.kind)}
}

// reason strips the path that os error strings repeat after it.
func reason(err error) string {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err.Error()
	}
	return err.Error()
}

func hasStdin() bool {
	return fileutil.HasStdin()
}

func isTerminal(f *os.File) bool {
	fd := f.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

const banner = `███████╗███████╗███████╗██╗███╗   ██╗██████╗ ███████╗██████╗
██╔════╝██╔════╝██╔════╝██║████╗  ██║██╔══██╗██╔════╝██╔══██╗
███████╗███████╗█████╗  ██║██╔██╗ ██║██║  ██║█████╗  ██████╔╝
╚════██║╚════██║██╔══╝  ██║██║╚██╗██║██║  ██║██╔══╝  ██╔══██╗
███████║███████║██║     ██║██║ ╚████║██████╔╝███████╗██║  ██║
╚══════╝╚══════╝╚═╝     ╚═╝╚═╝  ╚═══╝╚═════╝ ╚══════╝╚═╝  ╚═╝
   Sources & Sinks • Created By Sharo_k_h`

func printBanner(w io.Writer) {
	fmt.Fprintln(w, banner)
	fmt.Fprintln(w)
}

// helpText documents the command for people and for automation agents, which
// typically start by reading -h and then parse -json output.
const helpText = `Usage:
  ssfinder -f <file|dir>   Scan a JS file, or every .js/.mjs/.cjs under a directory
  ssfinder -u <url>        Fetch a JS file from a URL and scan it
  ssfinder -l <list>       Scan the URLs or paths listed in a file (one per line)
  cat list.txt | ssfinder  Same list from stdin

Input:
  -u, -url string          URL of a JS file to fetch and analyze
  -f, -file string         JS file, or directory scanned recursively
  -l, -list string         File listing URLs or paths, one per line ('#' starts a comment)
  -exclude strings         Skip paths matching these names, globs or path fragments (default "node_modules")
  -ext strings             File extensions scanned in directories (default "js,mjs,cjs")
  -timeout int             HTTP timeout in seconds (default 30)
  -c, -concurrency int     Parallel workers (default: number of CPUs, 2 to 8)

Output:
  -json                    One compact JSON document on stdout (format below)
  -summary                 Counts per target instead of every finding
  -ctx int                 Bytes of code on each side of a match on long (minified) lines (default 60)
  -o, -output string       Also write the output to this file (always without color)
  -silent                  No banner
  -nc, -no-color           No ANSI colors (automatic when stdout is not a terminal)

JSON output (-json), a single line:
  {"summary":{...},"results":[{"target":"app.js","sources":[],"sinks":[...]}]}
  summary   files, urls, failed, with_findings, sources, sinks, and errors[]
  results   one entry per target with findings, in input order
  finding   name, description, line, col, code (+ severity for sinks)
  line, col 1-based position in the file as stored on disk or as fetched
            (col counts bytes). Minified files report their real position.
  code      the matched line, or the -ctx bytes around the match on long lines
  Nothing is written to stderr; failures are listed in summary.errors.
  With -summary the document has no results, and summary.targets holds the
  per-target counts, most findings first: use it to triage a large directory,
  then scan single files for the findings.

Exit codes:
  0  the scan ran, whether or not it found anything
  1  nothing was scanned (bad path, invalid input, every fetch failed)
  2  invalid command line

Examples:
  ssfinder -f /path/to/js -json             full report for an agent
  ssfinder -f /path/to/js -json -summary    counts per file first
  ssfinder -f app.min.js -json -ctx 300     more code around each finding
  ssfinder -u https://example.com/app.js -json
  ssfinder -f src -ext js,jsx,tsx,vue -json  include framework source files`

func printHelp(w io.Writer, banner bool) {
	if banner {
		printBanner(w)
	}
	fmt.Fprintln(w, helpText)
}
