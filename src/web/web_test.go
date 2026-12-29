package web

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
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

// TestStaticDotPaths pins dot-path handling: "//" and "/." both land on the
// index document — status 200, text/html, never an auto-generated directory
// listing, never a panic.
func TestStaticDotPaths(t *testing.T) {
	srv := httptest.NewServer(Handler())
	t.Cleanup(srv.Close)

	for _, p := range []string{"//", "/."} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status = %d, want 200 (index)", p, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("GET %s: content-type = %q, want text/html", p, ct)
		}
		if strings.Contains(string(body), "<pre>") {
			t.Fatalf("GET %s: auto-generated directory listing leaked", p)
		}
	}
}

// TestStaticTraversalCorpus pins path-cleaning behavior: dot-dot segments
// resolve only inside the embedded FS — escapes 404, cleaned real assets
// serve, every response carries a Content-Type, and repo-root content
// (openapi.yaml) never leaks.
func TestStaticTraversalCorpus(t *testing.T) {
	srv := httptest.NewServer(Handler())
	t.Cleanup(srv.Close)

	// Expectations pinned from the handler contract: handler-side
	// path.Clean + fs.Stat decides 200 vs 404; http.FileServer rejects the
	// encoded "/js/%2e%2e/" form.
	cases := []struct {
		path       string
		status     int
		contentSub string // expected substring of a 200 body
	}{
		{"/../openapi.yaml", http.StatusNotFound, ""},
		{"/%2e%2e/", http.StatusOK, "DOCTYPE"},
		{"/js/../js/state.js", http.StatusOK, "state.js"},
		{"/js/%2e%2e/state.js", http.StatusNotFound, ""},
		{"/js/../js/missing.js", http.StatusNotFound, ""},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			resp, err := http.Get(srv.URL + tc.path)
			if err != nil {
				t.Fatalf("GET %s: %v", tc.path, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("GET %s: status = %d, want %d", tc.path, resp.StatusCode, tc.status)
			}
			if ct := resp.Header.Get("Content-Type"); ct == "" {
				t.Fatalf("GET %s: missing Content-Type", tc.path)
			}
			if strings.Contains(string(body), "openapi: 3") {
				t.Fatalf("GET %s: repo-root content leaked above the embedded FS", tc.path)
			}
			if tc.status == http.StatusOK && tc.contentSub != "" && !strings.Contains(string(body), tc.contentSub) {
				t.Fatalf("GET %s: body lost expected %q content", tc.path, tc.contentSub)
			}
		})
	}
}

// TestAllAssetsReachable walks the embedded FS: every regular file is
// served with 200 and a non-empty body.
func TestAllAssetsReachable(t *testing.T) {
	srv := httptest.NewServer(Handler())
	t.Cleanup(srv.Close)

	count := 0
	err := fs.WalkDir(Assets(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		count++
		resp, err := http.Get(srv.URL + "/" + p)
		if err != nil {
			return fmt.Errorf("GET %s: %w", p, err)
		}
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return readErr
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("GET %s: status = %d, want 200", p, resp.StatusCode)
		}
		if len(body) == 0 {
			return fmt.Errorf("GET %s: empty body", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("embedded assets walk found no files")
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

// TestEmbeddedJSModuleImportsResolve verifies every static ES module import in
// assets/js/**/*.js points to an existing embedded file and every named symbol
// imported from it is actually exported there. Runs purely in Go (no Node).
func TestEmbeddedJSModuleImportsResolve(t *testing.T) {
	assets := Assets()
	exportsByPath := make(map[string]map[string]bool)
	sourcesByPath := make(map[string]string)

	exportDeclRe := regexp.MustCompile(`(?m)^\s*export\s+(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	exportListRe := regexp.MustCompile(`export\s*\{([^}]+)\}`)

	err := fs.WalkDir(assets, "js", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".js") {
			return err
		}
		b, err := fs.ReadFile(assets, p)
		if err != nil {
			return err
		}
		src := string(b)
		sourcesByPath[p] = src
		exps := make(map[string]bool)
		for _, m := range exportDeclRe.FindAllStringSubmatch(src, -1) {
			exps[m[1]] = true
		}
		for _, m := range exportListRe.FindAllStringSubmatch(src, -1) {
			for _, item := range strings.Split(m[1], ",") {
				item = strings.TrimSpace(item)
				if item == "" {
					continue
				}
				if parts := strings.Split(item, " as "); len(parts) == 2 {
					exps[strings.TrimSpace(parts[1])] = true
				} else {
					exps[item] = true
				}
			}
		}
		exportsByPath[p] = exps
		return nil
	})
	if err != nil {
		t.Fatalf("walk js assets: %v", err)
	}
	if len(sourcesByPath) == 0 {
		t.Fatal("no embedded JS modules found")
	}

	importRe := regexp.MustCompile(`(?s)import\s+(\*\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*|\{[^}]+\})\s+from\s+['"]([^'"]+)['"]`)
	for p, src := range sourcesByPath {
		for _, m := range importRe.FindAllStringSubmatch(src, -1) {
			spec, rawTarget := strings.TrimSpace(m[1]), m[2]
			var target string
			if strings.HasPrefix(rawTarget, "/") {
				target = strings.TrimPrefix(path.Clean(rawTarget), "/")
			} else {
				target = path.Clean(path.Join(path.Dir(p), rawTarget))
			}
			exps, ok := exportsByPath[target]
			if !ok {
				t.Errorf("%s imports missing module %q (resolved %q)", p, rawTarget, target)
				continue
			}
			if strings.HasPrefix(spec, "{") {
				inner := strings.TrimSuffix(strings.TrimPrefix(spec, "{"), "}")
				for _, item := range strings.Split(inner, ",") {
					item = strings.TrimSpace(item)
					if item == "" {
						continue
					}
					name := item
					if parts := strings.Split(item, " as "); len(parts) == 2 {
						name = strings.TrimSpace(parts[0])
					}
					if !exps[name] {
						t.Errorf("%s imports %q from %q, but %q does not export it", p, name, rawTarget, target)
					}
				}
			}
		}
	}
}

// TestWebJSRegressions runs targeted behavioral checks against the pure-JS
// ES modules using Node when available, pinning the fixes from the code review
// (scan status colors, dblclick tracker, descendant counting, SSE backoff &
// abort race). Skips gracefully when node is not installed.
func TestWebJSRegressions(t *testing.T) {
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping JS behavioral tests")
	}
	jsDir, err := filepath.Abs("assets/js")
	if err != nil {
		t.Fatalf("abs assets/js: %v", err)
	}
	script := `
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const dir = process.env.FS_JS_DIR;
const load = (rel) => import(pathToFileURL(path.join(dir, rel)).href);

// Stub browser storage and location before importing api.js
const store = () => {
  const m = new Map();
  return { getItem: (k) => m.has(k) ? m.get(k) : null, setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) };
};
globalThis.localStorage = store();
globalThis.sessionStorage = store();
globalThis.location = { protocol: 'http:', origin: 'http://127.0.0.1:8765', hostname: '127.0.0.1', port: '8765' };

const fmt = await load('format.js');
const dom = await load('dom.js');
const sm = await load('sitemap-shared.js');
const { ApiClient } = await load('api.js');

// 1. Scan status helpers
assert.equal(fmt.scanGlyph('running'), '●');
assert.equal(fmt.scanGlyph('finished'), '✔');
assert.equal(fmt.scanGlyph('error'), '✖');
assert.equal(fmt.scanGlyph('stopped'), '■');
assert.equal(fmt.scanGlyph('other'), '·');
assert.equal(fmt.scanStatusColorVar('running'), '--green');
assert.equal(fmt.scanStatusColorVar('finished'), '--green-soft');
assert.equal(fmt.scanStatusColorVar('error'), '--red');
assert.equal(fmt.scanStatusColorVar('stopped'), '--fg-muted');
assert.equal(fmt.scanStatusFgClass('finished'), 'f-gsoft');
assert.ok(fmt.severitySummaryBadgesHTML({ critical: 2, low: 1 }).includes('Critical 2'));
assert.ok(fmt.severitySummaryBadgesHTML({ critical: 2 }, { lowercase: true }).includes('critical 2'));
assert.equal(fmt.severitySummaryBadgesHTML({}, { emptyHTML: 'EMPTY' }), 'EMPTY');

// 2. Synthetic double-click tracker
const dbl = dom.createDblClickTracker(500);
assert.equal(dbl('a'), false);
assert.equal(dbl('a'), true);
assert.equal(dbl('a'), false); // latch reset after firing
assert.equal(dbl('b'), false);

// 3. Descendant counting with status filters
const tree = {
  children: {
    ok: { status_code: 200, children: { redir: { status_code: 302, children: {} }, err: { status_code: 404, children: {} } } },
  },
};
assert.equal(sm.countDescendants(tree, 'all'), 3);
assert.equal(sm.countDescendants(tree, 'no3xx'), 2);
assert.equal(sm.countDescendants(tree, 'no4xx'), 2);

// 4. ApiClient.streamScan backoff doubles on 0-frame drops, resets after delivered frame,
//    and never fires onTerminalError after stop().
const sleeps = [];
const realSetTimeout = globalThis.setTimeout;
globalThis.setTimeout = (fn, ms) => {
  sleeps.push(ms);
  return realSetTimeout(fn, 0);
};

let attempt = 0;
let terminalCalls = [];
const encoder = new TextEncoder();
const streamOf = (chunks) => new ReadableStream({
  start(controller) {
    for (const c of chunks) controller.enqueue(encoder.encode(c));
    controller.close();
  },
});

let stopFn = null;
globalThis.fetch = async () => {
  attempt++;
  if (attempt === 1) return { ok: true, status: 200, body: streamOf([]) }; // 0 frames -> sleep 1000
  if (attempt === 2) return { ok: true, status: 200, body: streamOf([]) }; // 0 frames -> sleep 2000
  if (attempt === 3) return { ok: true, status: 200, body: streamOf(['event: log\ndata: {"category":"general","text":"hi"}\n\n']) }; // delivered -> resets to 1000
  if (attempt === 4) {
    stopFn(); // abort right before 404 returns -> onTerminalError must NOT fire
    return { ok: false, status: 404, body: null };
  }
  return { ok: false, status: 500, body: null };
};

const client = new ApiClient();
await new Promise((resolve) => {
  stopFn = client.streamScan('scan-1', 7, {
    onTerminalError: (g, msg) => terminalCalls.push([g, msg]),
  });
  const check = () => {
    if (attempt >= 4) resolve();
    else realSetTimeout(check, 5);
  };
  realSetTimeout(check, 5);
});
await new Promise((r) => realSetTimeout(r, 20));

assert.deepEqual(sleeps.slice(0, 3), [1000, 2000, 1000], 'expected 1s -> 2s -> 1s backoff sequence');
assert.equal(terminalCalls.length, 0, 'aborted stream must not fire onTerminalError');

// 5. Default connection: a loopback page on the server's default port
//    defaults to the canonical http://localhost:8765 spelling (loopback
//    sibling CORS makes it work from 127.0.0.1 too), other http(s) pages
//    default to their own origin, non-http(s) falls back; a saved URL wins.
const loc = (origin, proto) => {
  const u = new URL(origin);
  globalThis.location = { protocol: proto, origin, hostname: u.hostname, port: u.port };
};
loc('http://127.0.0.1:8765', 'http:');
assert.equal(new ApiClient().baseURL, 'http://localhost:8765'); // canonical default on the default port
loc('http://localhost:8765', 'http:');
assert.equal(new ApiClient().baseURL, 'http://localhost:8765');
loc('http://127.0.0.1:9000', 'http:');
assert.equal(new ApiClient().baseURL, 'http://127.0.0.1:9000'); // custom port stays origin
loc('https://fs.example.com', 'https:');
assert.equal(new ApiClient().baseURL, 'https://fs.example.com'); // remote deployment stays origin
loc('file:///tmp/dashboard.html', 'file:');
assert.equal(new ApiClient().baseURL, 'http://localhost:8765'); // non-http(s) fallback
loc('http://127.0.0.1:8765', 'http:');
localStorage.setItem('fire_starter_base_url', 'http://example.com:9999');
assert.equal(new ApiClient().baseURL, 'http://example.com:9999'); // saved URL wins
localStorage.removeItem('fire_starter_base_url');
const defApi = new ApiClient();
defApi.setBaseURL('');
assert.equal(defApi.baseURL, 'http://localhost:8765'); // blank save resets to the default
localStorage.removeItem('fire_starter_base_url'); // blank save persists the default explicitly
`
	cmd := exec.Command(nodeBin, "--input-type=module", "-e", script)
	cmd.Env = append(cmd.Environ(), "FS_JS_DIR="+jsDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node JS regression tests failed: %v\n%s", err, string(out))
	}
}
