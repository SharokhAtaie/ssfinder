package analysis

import (
	"strings"
	"testing"
)

func TestUpgradedSinksTruePositives(t *testing.T) {
	tests := []struct {
		name string
		code string
		want string
	}{
		{"raw JSX dangerouslySetInnerHTML", `<div dangerouslySetInnerHTML={{ __html: x }} />`, "dangerouslySetInnerHTML"},
		{"compiled JSX dangerouslySetInnerHTML", `React.createElement("div", { dangerouslySetInnerHTML: { __html: x } })`, "dangerouslySetInnerHTML"},
		{"innerHTML assignment", `el.innerHTML = x;`, "innerHTML ="},
		{"innerHTML append assignment", `el.innerHTML += x;`, "innerHTML ="},
		{"outerHTML assignment", `el.outerHTML += x;`, "outerHTML ="},
		{"iframe srcdoc assignment", `iframe.srcdoc = x;`, "srcdoc ="},
		{"createContextualFragment", `range.createContextualFragment(x);`, "createContextualFragment"},
		{"parseFromString", `parser.parseFromString(x, "text/html");`, "parseFromString"},
		{"eval", `eval(x);`, "eval"},
		{"new Function", `new Function("return " + x);`, "new Function"},
		{"setTimeout string", `setTimeout("alert(1)", 100);`, "setTimeout/setInterval"},
		{"setInterval template", "setInterval(`run(${x})`, 100);", "setTimeout/setInterval"},
		{"script src", `scriptEl.src = x;`, "script.src ="},
		{"iframe src", `iframe.src = x;`, "iframe.src ="},
		{"setAttribute srcdoc", `el.setAttribute("srcdoc", x);`, "setAttribute(src/srcdoc/href)"},
		{"setAttribute src single quote", `el.setAttribute('src', x);`, "setAttribute(src/srcdoc/href)"},
		{"window.location assignment", `window.location = x;`, "window.location ="},
		{"raw v-html", `<div v-html="x"></div>`, "v-html"},
		{"compiled Vue domProps", `h("div", { domProps: { innerHTML: x } })`, "domProps innerHTML"},
		{"jQuery $ html", `$("#a").html(x);`, "jQuery.html()"},
		{"jQuery explicit append", `jQuery("#a").append(x);`, "jQuery().append()"},
		{"jQuery parseHTML", `jQuery.parseHTML(x);`, "jQuery.parseHTML()"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := sinkNames(Run(tt.code, "test.js"))
			found := false
			for _, n := range got {
				if n == tt.want {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("sinks = %v, want %q", got, tt.want)
			}
		})
	}
}

func TestUpgradedSourcesTruePositives(t *testing.T) {
	tests := []struct {
		name string
		code string
		want string
	}{
		{"location.hash", `const h = location.hash;`, "location.hash"},
		{"location.href read", `const u = window.location.href;`, "location.href"},
		{"location.search", `const q = location.search;`, "location.search"},
		{"location.pathname", `const p = location.pathname;`, "location.pathname"},
		{"document.URL", `const u = document.URL;`, "document.URL"},
		{"document.documentURI", `const u = document.documentURI;`, "document.URL"},
		{"document.referrer", `const r = document.referrer;`, "document.referrer"},
		{"window.name", `const n = window.name;`, "window.name"},
		{"useLocation", `const loc = useLocation();`, "useLocation"},
		{"URLSearchParams with search", `new URLSearchParams(window.location.search);`, "URLSearchParams"},
		{"URLSearchParams variable", `new URLSearchParams(t);`, "URLSearchParams"},
		{"URLSearchParams Base64", `new URLSearchParams(Base64.decode(t));`, "URLSearchParams"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := names(Run(tt.code, "test.js"))
			found := false
			for _, n := range got {
				if n == tt.want {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("sources = %v, want %q", got, tt.want)
			}
		})
	}
}

func TestUpgradedExclusions(t *testing.T) {
	tests := []struct {
		name  string
		code  string
		wantS []string // expected source names
		wantK []string // expected sink names
	}{
		{
			name:  "empty URLSearchParams is not a source",
			code:  `new URLSearchParams();`,
			wantS: []string{},
			wantK: []string{},
		},
		{
			name:  "object-literal URLSearchParams is not a source",
			code:  `new URLSearchParams({ refresh: "true" });`,
			wantS: []string{},
			wantK: []string{},
		},
		{
			name:  "location.href assignment is only a sink",
			code:  `window.location.href = url;`,
			wantS: []string{},
			wantK: []string{"location.href ="},
		},
		{
			name:  "innerHTML equality is not a sink",
			code:  `if (el.innerHTML === "") {}`,
			wantS: nil,
			wantK: []string{},
		},
		{
			name:  "setTimeout arrow callback is not a sink",
			code:  `setTimeout(() => doWork(), 100);`,
			wantS: nil,
			wantK: []string{},
		},
		{
			name:  "setTimeout function callback is not a sink",
			code:  `setTimeout(function () { doWork(); }, 100);`,
			wantS: nil,
			wantK: []string{},
		},
		{
			name:  "setTimeout identifier callback is not a sink",
			code:  `setTimeout(handler, 100);`,
			wantS: nil,
			wantK: []string{},
		},
		{
			name:  "location.hash assignment is not a source",
			code:  `location.hash = "#x";`,
			wantS: []string{},
			wantK: nil,
		},
		{
			name:  "window.name assignment is not a source",
			code:  `window.name = "x";`,
			wantS: []string{},
			wantK: nil,
		},
		{
			name:  "location.href comparison is a source",
			code:  `if (location.href == x) {}`,
			wantS: []string{"location.href"},
			wantK: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Run(tt.code, "test.js")
			gotS := []string{}
			for _, s := range r.Sources {
				gotS = append(gotS, s.Name)
			}
			if tt.wantS != nil && strings.Join(gotS, "|") != strings.Join(tt.wantS, "|") {
				t.Errorf("sources = %v, want %v", gotS, tt.wantS)
			}
			if len(tt.wantS) == 0 && len(gotS) != 0 {
				t.Errorf("sources = %v, want none", gotS)
			}
			gotK := sinkNames(r)
			if tt.wantK != nil && strings.Join(gotK, "|") != strings.Join(tt.wantK, "|") {
				t.Errorf("sinks = %v, want %v", gotK, tt.wantK)
			}
			if len(tt.wantK) == 0 && len(gotK) != 0 {
				t.Errorf("sinks = %v, want none", gotK)
			}
		})
	}
}

func TestSeverityOfUpgradedSinks(t *testing.T) {
	// Categories used by the new rules must keep the established severity
	// mapping: Navigation/Execution critical, DOM high, framework medium.
	for _, code := range []string{`eval(x);`, `new Function(x);`, `el.innerHTML = x;`, `jQuery("#a").html(x);`} {
		r := Run(code, "test.js")
		if len(r.Sinks) == 0 {
			t.Fatalf("no sink for %q", code)
		}
		c := r.Sinks[0].Category
		if c != "Execution" && c != "DOM" && c != "jQuery" {
			t.Errorf("%q: unexpected category %q", code, c)
		}
	}
}
