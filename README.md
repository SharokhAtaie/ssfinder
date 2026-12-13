# SSFinder

[![Go Report Card](https://goreportcard.com/badge/github.com/SharokhAtaie/ssfinder)](https://goreportcard.com/report/github.com/SharokhAtaie/ssfinder)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**DOM XSS source/sink finder** — static analysis for user-controllable sources (e.g. `URLSearchParams`, `postMessage` listeners) and dangerous sinks (e.g. `location.href =`, `document.write`) in JavaScript.

Built for two audiences: people reading a terminal, and **automation agents that pipe the JSON**.

## Features

- **Sources**: URL APIs, `postMessage` listeners, React/Router hooks, Next.js/Vue/Svelte route data
- **Sinks**: navigation/redirects, `document.write`, `insertAdjacentHTML`, React/Vue/Angular/jQuery
- **Real positions**: every finding reports `line:col` in the file **as stored on disk** — minified files included, so a result can be checked against the original bytes
- **Agent-ready output**: one compact JSON document, summary first, deterministic order, no ANSI escapes off-terminal, failures inside the document
- **Fast**: no beautification pass, pre-compiled literal-prefixed regexes, O(log n) position lookup, worker pool
- **Safe to run**: static analysis only; JavaScript is never executed

## Installation

```bash
go install github.com/SharokhAtaie/ssfinder@latest
```

## Usage

```bash
# Scan a local JS file
ssfinder -f script.js

# Scan a directory recursively (default extensions: js, mjs, cjs)
ssfinder -f /path/to/js

# Fetch and scan a remote JS file
ssfinder -u https://example.com/app.js

# Targets listed in a file (URLs or paths), one per line, '#' comments
ssfinder -l targets.txt

# Targets from stdin
cat targets.txt | ssfinder

# JSON for an agent or a script
ssfinder -f /path/to/js -json

# Triage a big directory first: counts per file, no findings
ssfinder -f /path/to/js -json -summary

# More code around each finding on minified lines
ssfinder -f app.min.js -json -ctx 300

# Framework sources: scan .jsx/.ts/.tsx/.vue too
ssfinder -f src -ext js,jsx,ts,tsx,vue -json

# Save the report as well
ssfinder -f /path/to/js -json -o report.json
```

### Flags

| Flag | Description |
|------|-------------|
| `-u`, `-url` | URL of a JS file to fetch and analyze |
| `-f`, `-file` | JS file, or directory scanned recursively |
| `-l`, `-list` | File listing URLs or paths, one per line (`#` starts a comment) |
| `-exclude` | Skip paths matching these names, globs or path fragments (default `node_modules`) |
| `-ext` | File extensions scanned in directories (default `js,mjs,cjs`) |
| `-timeout` | HTTP timeout in seconds (default 30) |
| `-c`, `-concurrency` | Parallel workers (default: number of CPUs, 2 to 8) |
| `-json` | One compact JSON document on stdout |
| `-summary` | Counts per target instead of every finding |
| `-ctx` | Bytes of code on each side of a match on long (minified) lines (default 60) |
| `-o`, `-output` | Also write the output to this file (always without color) |
| `-silent` | No banner |
| `-nc`, `-no-color` | No ANSI colors (automatic when stdout is not a terminal) |

### Finding meaning

- **Sink** = dangerous operation that can execute or inject content.
  Severity follows the category: `Navigation`/`Execution` → `critical`, `DOM` → `high`, framework sinks → `medium`.
- **Source** = user-controllable input. A match is skipped when it is the **target of an assignment**
  (`router.query = {}` is a write, not a read); comparisons (`==`, `===`) still count.
- Matches are de-duplicated by position and word boundary: `MyURLSearchParams(` is not `URLSearchParams(`,
  and `document.location.href = x` is reported once, by the most specific rule.

## Using it from an AI agent

The JSON output is the stable contract. One line, one document, parse once:

```bash
ssfinder -f /path/to/js -json
```

```json
{"summary":{"files":6,"urls":0,"failed":0,"with_findings":3,"sources":5,"sinks":11},"results":[{"target":"app.js","sources":[{"name":"URLSearchParams","description":"URL params","line":4,"col":15,"code":"const p = new URLSearchParams(location.search);"}],"sinks":[{"name":"location.href =","description":"URL redirect","severity":"critical","line":9,"col":1,"code":"location.href = next;"}]}]}
```

What is guaranteed for machines:

- **stdout only.** In `-json` mode stderr stays empty; failures are listed in `summary.errors`
  (`{"target":..., "error":...}`, capped at 50 with `errors_omitted` giving the remainder).
- **No ANSI escapes** and no banner when stdout is not a terminal.
- **One compact line**, no HTML escaping (`&&`, `<`, `>` stay readable), stable field names.
- **Deterministic order**: targets in input/walk order, findings by severity then position.
- **Summary first**, so a caller can decide whether to read further without parsing everything.
- **Real positions**: `line` and `col` are 1-based and refer to the target as stored/fetched
  (`col` counts bytes). `code` is the matched line, or the `-ctx` window around the match on long lines.
- **Empty lists are `[]`**, not `null`.
- **Exit codes**: `0` the scan ran (found or not), `1` nothing was scanned (bad path, invalid input,
  every fetch failed), `2` invalid command line. A clean file is a success.

Recommended flow for an agent scanning a large tree:

1. `ssfinder -f <dir> -json -summary` → `summary.targets` lists files by finding count, most first.
2. `ssfinder -f <file> -json -ctx 200` → full findings for the files worth reading.
3. Use `line:col` to open the exact spot; the `code` field is the evidence, no need to re-read the file.

Notes:

- `results` contains only targets **with** findings; a target absent from `results` is clean.
- A URL that returns an HTML page (a login redirect, an error page) is reported as a failure, not as a
  clean JavaScript file.
- Binary and UTF-16 files are reported as errors instead of yielding a silent empty result.

## Example Output

```
▸ Target /tmp/js/app.js
────────────────────────────────────────────────────────────────────────
  Sources: 2  Sinks: 2

▸ Sinks
────────────────────────────────────────────────────────────────────────
  [Navigation] 9:1          | location.href = | if (a && b) { location.href = next; }
  [DOM]        12:1         | document.write | document.write(html);

▸ Sources
────────────────────────────────────────────────────────────────────────
  [URL]        4:15         | URLSearchParams | const p = new URLSearchParams(location.search);
  [React]      7:19         | useSearchParams | const [sp] = useSearchParams();

▸ Summary
────────────────────────────────────────────────────────────────────────
  Scanned 1 file · 1 with findings · 2 sources · 2 sinks
```

With `-summary`, the summary lists per-target counts instead:

```
▸ Summary
────────────────────────────────────────────────────────────────────────
  Scanned 2 files · 2 with findings · 2 sources · 3 sinks

   Sinks  Sources  Target
       2        1  /tmp/js/app.js
       1        1  /tmp/js/vendor.js
```

## Development

```bash
go test ./...          # unit and end-to-end CLI tests
go test -race ./...    # data race check
go test ./analysis -run xxx -bench .   # scanner benchmarks
```

## Project Structure

```
ssfinder/
├── main.go              # CLI: flags, target collection, worker pool, exit codes
├── main_test.go         # end-to-end CLI tests through the built binary
├── analysis/
│   ├── run.go           # Result, Options, Run
│   ├── patterns.go      # rule model: compile, match, overlap resolution
│   ├── sources.go       # source rules
│   ├── sinks.go         # sink rules
│   └── position.go      # line index, line:col, snippet windows
├── functions/
│   └── functions.go     # HTTP fetch, URL validation, input checks
└── output/
    └── printer.go       # text report, summary, JSON document
```

## Performance

- The file as stored is analyzed directly: no beautification pass (a 3 MB single-line bundle used to
  spend ~35 s being reformatted before ~1.6 s of analysis; it is now scanned in ~15 ms).
- Patterns start with literals so the regexp engine can skip non-candidates.
- Positions come from one line index, so line/column lookup does not rescan the input per match.
- Files and URLs are scanned by a small worker pool; results are ordered afterwards, so output is deterministic.

## Security Notes

Static analysis only: the tool never executes JavaScript and only issues `GET` requests for `-u`/`-l`.
Fetched bodies are capped at 20 MiB and requests time out (`-timeout`).

## License

MIT License - see LICENSE file for details

---

**Created by Sharo_k_h**
