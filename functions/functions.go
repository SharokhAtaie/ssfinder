// Package functions provides HTTP fetch, URL validation, and input checks.
package functions

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
)

// DefaultTimeout is how long a URL fetch may take in total.
const DefaultTimeout = 30 * time.Second

// MaxBodyBytes caps how much of a response body is read. A larger body makes
// the fetch fail instead of being silently analyzed only in part.
const MaxBodyBytes = 20 << 20 // 20 MiB

// userAgent is a common browser-like agent so CDNs and servers return the JS
// file instead of a bot-check page.
const userAgent = "Mozilla/5.0 (compatible; SSFinder/1.0)"

// httpClient is shared so that keep-alive connections are reused across URLs.
var httpClient = &http.Client{}

// Get fetches urlString and returns the response body. It fails on transport
// errors and timeouts, on non-2xx status codes, and on bodies larger than
// MaxBodyBytes. timeout <= 0 means DefaultTimeout.
func Get(urlString string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlString, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return "", fmt.Errorf("timed out after %s", timeout)
		}
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > MaxBodyBytes {
		return "", fmt.Errorf("response is larger than %d bytes", MaxBodyBytes)
	}
	return string(body), nil
}

// IsValidURL reports whether urlString is an absolute http or https URL with a
// host, which is what Get can fetch.
func IsValidURL(urlString string) bool {
	u, err := url.Parse(urlString)
	if err != nil {
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// LooksLikeHTML reports whether body starts like an HTML document. Servers
// often answer requests for missing JS files with the site's HTML page and a
// 200 status, and scanning that page as if it were the script misleads.
func LooksLikeHTML(body string) bool {
	s := strings.TrimPrefix(body, "\xEF\xBB\xBF")
	s = strings.TrimLeftFunc(s, unicode.IsSpace)
	if len(s) < 5 || s[0] != '<' {
		return false
	}
	head := strings.ToLower(s[:5])
	return head == "<!doc" || head == "<html"
}

// Text converts a file to the string to scan. The patterns are plain ASCII, so
// a UTF-16 or binary file would yield no findings without any hint why; those
// are rejected instead. Other encodings are scanned as-is: the patterns are
// ASCII and still match.
func Text(b []byte) (string, error) {
	if len(b) >= 2 && ((b[0] == 0xFF && b[1] == 0xFE) || (b[0] == 0xFE && b[1] == 0xFF)) {
		return "", errors.New("UTF-16 file, convert it to UTF-8 first")
	}
	// JavaScript source never contains NUL bytes; UTF-16 without a BOM and
	// binaries do.
	head := b
	if len(head) > 1024 {
		head = head[:1024]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return "", errors.New("not a text file (binary or UTF-16 content)")
	}
	return string(b), nil
}
