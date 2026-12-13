package functions

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestIsValidURL(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		expected bool
	}{
		{"valid https", "https://example.com/script.js", true},
		{"valid http", "http://example.com/app.js", true},
		{"valid with port", "http://localhost:8080/bundle.js", true},
		{"empty", "", false},
		{"no protocol", "example.com/file.js", false},
		{"just protocol", "https://", false},
		{"other scheme", "file:///etc/passwd", false},
		{"javascript scheme", "javascript:alert(1)", false},
		{"host only", "https://example.com", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsValidURL(tt.url); got != tt.expected {
				t.Errorf("IsValidURL(%q) = %v, want %v", tt.url, got, tt.expected)
			}
		})
	}
}

func TestGet(t *testing.T) {
	t.Run("returns the body on 200", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("User-Agent") == "" {
				t.Error("request has no User-Agent")
			}
			w.Write([]byte("window.open(u);"))
		}))
		defer srv.Close()

		body, err := Get(srv.URL, 5*time.Second)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if body != "window.open(u);" {
			t.Errorf("body = %q", body)
		}
	})

	t.Run("fails on non-2xx", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "nope", http.StatusNotFound)
		}))
		defer srv.Close()

		if _, err := Get(srv.URL, 5*time.Second); err == nil {
			t.Fatal("expected an error for a 404 response")
		} else if !strings.Contains(err.Error(), "404") {
			t.Errorf("error %q should mention the status code", err)
		}
	})

	t.Run("fails on an unreachable server", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		srv.Close() // shut down immediately so nothing listens

		if _, err := Get(srv.URL, 1*time.Second); err == nil {
			t.Fatal("expected an error for a dead server")
		}
	})

	t.Run("times out", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(500 * time.Millisecond)
		}))
		defer srv.Close()

		if _, err := Get(srv.URL, 50*time.Millisecond); err == nil {
			t.Fatal("expected a timeout error")
		}
	})

	t.Run("rejects oversized bodies", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write(make([]byte, MaxBodyBytes+1))
		}))
		defer srv.Close()

		if _, err := Get(srv.URL, 30*time.Second); err == nil {
			t.Fatal("expected an error for a body over MaxBodyBytes")
		}
	})

	t.Run("rejects an invalid URL before any request", func(t *testing.T) {
		if _, err := Get("http://[::1]:namedport", 1*time.Second); err == nil {
			t.Fatal("expected a request-construction error")
		}
	})
}

func TestLooksLikeHTML(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{"doctype", "<!DOCTYPE html><html><body>x</body></html>", true},
		{"html with leading space", "\n  <html><head></head></html>", true},
		{"html with a BOM", "\xEF\xBB\xBF<html></html>", true},
		{"uppercase", "<HTML><BODY>x</BODY></HTML>", true},
		{"javascript", "window.open(u);", false},
		{"javascript that starts with a tag", "<div>{x}</div>", false},
		{"json", `{"a":1}`, false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := LooksLikeHTML(tt.body); got != tt.want {
				t.Errorf("LooksLikeHTML(%q) = %v, want %v", tt.body, got, tt.want)
			}
		})
	}
}

func TestText(t *testing.T) {
	t.Run("plain source is returned as is", func(t *testing.T) {
		src := "const p = new URLSearchParams(location.search);\n"
		got, err := Text([]byte(src))
		if err != nil || got != src {
			t.Errorf("Text() = %q, %v", got, err)
		}
	})

	t.Run("UTF-8 BOM is kept so columns match the file", func(t *testing.T) {
		// Editors hide the BOM but it is a byte in the file; the analysis
		// drops it from columns itself, so Text must not rewrite the input.
		src := "\xEF\xBB\xBFwindow.open(u);"
		got, err := Text([]byte(src))
		if err != nil || got != src {
			t.Errorf("Text() = %q, %v", got, err)
		}
	})

	t.Run("UTF-16 is rejected", func(t *testing.T) {
		if _, err := Text([]byte{0xFF, 0xFE, 'a', 0x00}); err == nil {
			t.Error("expected an error for UTF-16 input")
		}
	})

	t.Run("binary is rejected", func(t *testing.T) {
		if _, err := Text([]byte{0x00, 0x01, 0x02, 0x03}); err == nil {
			t.Error("expected an error for binary input")
		}
	})

	t.Run("NUL after the probe window is not rejected", func(t *testing.T) {
		src := append([]byte(strings.Repeat("a", 2048)), 0x00)
		if _, err := Text(src); err != nil {
			t.Errorf("a NUL far into a large text file should not reject it: %v", err)
		}
	})
}
