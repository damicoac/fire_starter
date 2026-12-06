package web

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"fire_starter/src/api"
)

func TestHandlerServesIndex(t *testing.T) {
	srv := httptest.NewServer(Handler())
	t.Cleanup(srv.Close)

	for _, p := range []string{"/", "/index.html"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200", p, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("GET %s: content-type = %q, want text/html", p, ct)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
			t.Fatalf("GET %s: cache-control = %q, want no-cache", p, cc)
		}
	}
}

// TestHandlerMissingAsset404 pins the 404 contract (no SPA fallback) and the
// no-cache mark on the 404 path.
func TestHandlerMissingAsset404(t *testing.T) {
	srv := httptest.NewServer(Handler())
	t.Cleanup(srv.Close)

	for _, p := range []string{"/does-not-exist.js", "/js/missing.js", "/api/v1/scans"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s: status = %d, want 404 (no SPA fallback)", p, resp.StatusCode)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "no-cache" {
			t.Fatalf("GET %s: cache-control = %q, want no-cache (body: %.40s)", p, cc, string(body))
		}
	}
}

// TestHandlerNoDirectoryListings pins the 404-for-directories rule: the
// embedded assets must never be enumerable via auto-generated listings.
func TestHandlerNoDirectoryListings(t *testing.T) {
	srv := httptest.NewServer(Handler())
	t.Cleanup(srv.Close)

	for _, p := range []string{"/js/", "/js", "/views/"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s: status = %d, want 404 (no directory listing)", p, resp.StatusCode)
		}
		if strings.Contains(string(body), "state.js") {
			t.Fatalf("GET %s: directory listing leaked asset names", p)
		}
	}
}

// TestHandlerHardeningHeaders pins the defense-in-depth headers served with
// every static response.
func TestHandlerHardeningHeaders(t *testing.T) {
	srv := httptest.NewServer(Handler())
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	for name, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
	} {
		if got := resp.Header.Get(name); got != want {
			t.Fatalf("GET /: %s = %q, want %q (all headers: %v)", name, got, want, resp.Header)
		}
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("GET /: Content-Security-Policy = %q, want script-src 'self'", csp)
	}
}

func TestAssetsContainPlaceholder(t *testing.T) {
	f, err := Assets().Open("index.html")
	if err != nil {
		t.Fatalf("open index.html: %v", err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	if !strings.Contains(string(data), "Fire Starter") {
		t.Fatalf("index.html missing title marker")
	}
}

// TestDefaultScanConfigMatchesGo pins js/state.js's DEFAULT_SCAN_CONFIG
// literal to api.DefaultScanConfig(): the web form must prefill exactly the
// same defaults the server applies. Drift in either direction fails.
func TestDefaultScanConfigMatchesGo(t *testing.T) {
	stateJS, err := assetsFS.ReadFile("assets/js/state.js")
	if err != nil {
		t.Fatalf("read state.js: %v", err)
	}
	got, err := parseJSObjectLiteral(string(stateJS), "DEFAULT_SCAN_CONFIG")
	if err != nil {
		t.Fatalf("parse DEFAULT_SCAN_CONFIG from state.js: %v", err)
	}

	goCfg := api.DefaultScanConfig()
	raw, err := json.Marshal(goCfg)
	if err != nil {
		t.Fatalf("marshal DefaultScanConfig: %v", err)
	}
	var want map[string]any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("unmarshal DefaultScanConfig: %v", err)
	}

	for key, wantVal := range want {
		gotVal, ok := got[key]
		if !ok {
			t.Errorf("js/state.js DEFAULT_SCAN_CONFIG missing key %q (Go default %v)", key, wantVal)
			continue
		}
		if !reflect.DeepEqual(gotVal, wantVal) {
			t.Errorf("DEFAULT_SCAN_CONFIG[%q] = %v (%T), Go default %v (%T)", key, gotVal, gotVal, wantVal, wantVal)
		}
	}
	if len(got) != len(want) {
		for key := range got {
			if _, ok := want[key]; !ok {
				t.Errorf("js/state.js DEFAULT_SCAN_CONFIG has extra key %q not in api.DefaultScanConfig()", key)
			}
		}
	}
}

// parseJSObjectLiteral extracts `export const NAME = { ... };` from a JS
// module and returns key/value pairs. Values may be double-quoted strings,
// numbers, booleans, or (possibly empty) JSON arrays.
func parseJSObjectLiteral(src, name string) (map[string]any, error) {
	marker := "export const " + name + " = {"
	start := strings.Index(src, marker)
	if start < 0 {
		return nil, fmt.Errorf("literal %s not found", name)
	}
	bodyStart := start + len(marker)
	end := strings.Index(src[bodyStart:], "\n};")
	if end < 0 {
		return nil, fmt.Errorf("closing brace of %s not found", name)
	}
	body := src[bodyStart : bodyStart+end]

	out := make(map[string]any)
	var entry strings.Builder
	depth := 0
	inStr := false
	esc := false
	flush := func() error {
		s := strings.TrimSpace(entry.String())
		entry.Reset()
		if s == "" {
			return nil
		}
		colon := strings.Index(s, ":")
		if colon < 0 {
			return fmt.Errorf("entry %q missing key: value form", s)
		}
		key := strings.TrimSpace(s[:colon])
		valStr := strings.TrimSpace(s[colon+1:])
		val, err := parseJSValue(valStr)
		if err != nil {
			return fmt.Errorf("key %s: %w", key, err)
		}
		out[key] = val
		return nil
	}
	for _, r := range body {
		switch {
		case inStr:
			entry.WriteRune(r)
			if esc {
				esc = false
			} else if r == '\\' {
				esc = true
			} else if r == '"' {
				inStr = false
			}
		case r == '"':
			inStr = true
			entry.WriteRune(r)
		case r == '[' || r == '{':
			depth++
			entry.WriteRune(r)
		case r == ']' || r == '}':
			depth--
			entry.WriteRune(r)
		case r == ',' && depth == 0:
			if err := flush(); err != nil {
				return nil, err
			}
		default:
			entry.WriteRune(r)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

func parseJSValue(s string) (any, error) {
	switch {
	case strings.HasPrefix(s, `"`):
		v, err := strconv.Unquote(s)
		if err != nil {
			return nil, err
		}
		return v, nil
	case s == "[]":
		return []any{}, nil
	case s == "true":
		return true, nil
	case s == "false":
		return false, nil
	default:
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil, fmt.Errorf("unsupported literal %q", s)
		}
		return float64(n), nil
	}
}
