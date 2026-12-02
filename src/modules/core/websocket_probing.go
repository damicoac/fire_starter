package core

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type WebSocketProbingResult struct {
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

type WebSocketProbing struct {
	BaseModule
	Target  string
	results []WebSocketProbingResult

	// http11Client is a dedicated HTTP/1.1-only client: HTTP/2 transports
	// reject the Connection/Upgrade headers a WebSocket handshake requires,
	// which made https targets silently unprobeable.
	http11Client *http.Client

	// per-run probe bookkeeping (guarded by m.Mu)
	probeCount    int
	probeErrCount int
}

func NewWebSocketProbing(target string) *WebSocketProbing {
	m := &WebSocketProbing{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: EnsureHTTPPrefix(target),
	}
	m.http11Client = &http.Client{
		Timeout:   10 * time.Second,
		Transport: http11Transport(),
	}
	return m
}

// http11Transport clones the package default transport and forces HTTP/1.1
// so Upgrade/Connection headers reach the server. If the default transport
// has been replaced (e.g. by a test mock) it is used as-is.
func http11Transport() http.RoundTripper {
	if t, ok := getDefaultTransport().(*http.Transport); ok {
		tr := t.Clone()
		tr.ForceAttemptHTTP2 = false
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
		return tr
	}
	return getDefaultTransport()
}

// wsURLPattern extracts ws:// and wss:// URLs from crawled page bodies.
var wsURLPattern = regexp.MustCompile(`(?:ws|wss)://[^\s"'<>\\]+`)

// splitWSAuthority splits a ws-URL remainder into host[:port] and path.
func splitWSAuthority(rest string) (string, string) {
	if idx := strings.Index(rest, "/"); idx >= 0 {
		return rest[:idx], rest[idx:]
	}
	return rest, "/"
}

// wsEndpointDiscoveryBounds caps the crawl-driven discovery work so the extra
// traffic stays bounded: pages fetched for ws:// extraction and candidates
// collected from the crawl.
const (
	wsDiscoveryMaxPageFetches = 25
	wsDiscoveryMaxCandidates  = 50
	wsDiscoveryCrawlDepth     = 2
)

// discoverEndpoints crawls the target (session cookies attached) and unions
// the default guessed endpoints with:
//   - crawled URLs whose path contains /ws, /socket.io or /websocket
//     (case-insensitive),
//   - ws:// / wss:// URLs found in fetched page bodies (same-host URLs become
//     paths; foreign-host URLs are probed as absolute upgrade targets since
//     the target itself references them).
//
// Offline-testable: the crawl uses the WebCrawler seam and body fetches go
// through the module's own http11Client, so both httptest servers and the
// package mock transport drive it.
func (m *WebSocketProbing) discoverEndpoints(ctx context.Context) []string {
	guesses := []string{"/ws", "/socket.io/", "/chat", "/stream"}

	seen := make(map[string]bool, len(guesses))
	endpoints := make([]string, 0, len(guesses)+8)
	addEndpoint := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep == "" || !strings.HasPrefix(ep, "/") || seen[ep] {
			return
		}
		seen[ep] = true
		if len(endpoints) < wsDiscoveryMaxCandidates {
			endpoints = append(endpoints, ep)
		}
	}
	for _, g := range guesses {
		addEndpoint(g)
	}

	crawler := NewWebCrawler(m.Target, nil, wsDiscoveryCrawlDepth)
	crawler.MaxThreads = m.MaxThreads
	crawler.SetCookies(m.BaseModule.GetCookies())
	urls, err := crawler.Crawl(ctx)
	if err != nil || len(urls) == 0 {
		return endpoints
	}

	isKeywordPath := func(u string) bool {
		lower := strings.ToLower(u)
		return strings.Contains(lower, "/ws") ||
			strings.Contains(lower, "/socket.io") ||
			strings.Contains(lower, "/websocket")
	}
	extractPath := func(u string) string {
		if strings.HasPrefix(u, "ws://") || strings.HasPrefix(u, "wss://") {
			return strings.TrimPrefix(strings.TrimPrefix(u, "ws://"), "wss://")
		}
		return u
	}
	sameHost := func(host string) bool {
		target, err := url.Parse(m.Target)
		if err != nil {
			return true
		}
		return strings.EqualFold(host, target.Host)
	}
	absoluteWS := make(map[string]bool, 4)
	addAbsolute := func(u string) {
		if !absoluteWS[u] {
			absoluteWS[u] = true
		}
	}

	for _, u := range urls {
		path := extractPath(u)
		if idx := strings.IndexAny(path, "?#"); idx >= 0 {
			path = path[:idx]
		}
		if !isKeywordPath(path) {
			continue
		}
		if strings.HasPrefix(u, "ws://") || strings.HasPrefix(u, "wss://") {
			host, p := splitWSAuthority(path)
			if sameHost(host) {
				addEndpoint(p)
			} else {
				addAbsolute(u)
			}
			continue
		}
		if idx := strings.Index(path, m.hostPort()); idx >= 0 {
			path = path[idx+len(m.hostPort()):]
		}
		addEndpoint(path)
	}

	// Fetch a bounded subset of crawled pages and mine their bodies for
	// ws:// / wss:// URLs the crawler itself does not collect.
	fetches := 0
	for _, pageURL := range urls {
		if fetches >= wsDiscoveryMaxPageFetches || len(absoluteWS) >= wsDiscoveryMaxCandidates {
			break
		}
		if isKeywordPath(pageURL) {
			// Already probed directly; no need to fetch it again.
			continue
		}
		for _, u := range m.minePageForWS(ctx, pageURL, sameHost, addEndpoint) {
			addAbsolute(u)
		}
		fetches++
	}

	absolute := make([]string, 0, len(absoluteWS))
	for u := range absoluteWS {
		absolute = append(absolute, u)
	}
	sort.Strings(absolute)
	return append(endpoints, absolute...)
}

// hostPort returns the host[:port] component of m.Target for path splicing.
func (m *WebSocketProbing) hostPort() string {
	target, err := url.Parse(m.Target)
	if err != nil {
		return ""
	}
	return target.Host
}

// minePageForWS fetches one page and extracts ws:// / wss:// URLs from its
// body. Same-host URLs are added as endpoint paths; foreign-host URLs are
// returned so the caller can probe them absolutely.
func (m *WebSocketProbing) minePageForWS(ctx context.Context, pageURL string, sameHost func(string) bool, addEndpoint func(string)) []string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return nil
	}
	m.AttachSessionCookies(req, InputVector{})
	resp, err := m.http11Client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil
	}

	var foreign []string
	for _, match := range wsURLPattern.FindAllString(string(body), -1) {
		match = strings.TrimRight(match, "\"'<>")
		rest := strings.TrimPrefix(strings.TrimPrefix(match, "ws://"), "wss://")
		if idx := strings.IndexAny(rest, "?#"); idx >= 0 {
			rest = rest[:idx]
		}
		host, path := splitWSAuthority(rest)
		if sameHost(host) {
			addEndpoint(path)
		} else {
			foreign = append(foreign, match)
		}
	}
	return foreign
}

func (m *WebSocketProbing) Execute(ctx context.Context) ([]WebSocketProbingResult, error) {
	m.results = make([]WebSocketProbingResult, 0)
	m.Mu.Lock()
	m.probeCount = 0
	m.probeErrCount = 0
	m.Mu.Unlock()

	endpoints := m.discoverEndpoints(ctx)

	var wg sync.WaitGroup
	jobs := make(chan string, len(endpoints))
	for _, ep := range endpoints {
		jobs <- ep
	}
	close(jobs)

	for range m.MaxThreads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ep := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
					m.testWebSocket(ctx, ep)
				}
			}
		}()
	}

	wg.Wait()

	// Never end silently-empty: summarize the run outcome.
	m.Mu.Lock()
	if len(m.results) == 0 && ctx.Err() == nil {
		if m.probeErrCount > 0 {
			m.results = append(m.results, WebSocketProbingResult{
				Target: m.Target,
				Status: "inconclusive",
				Detail: fmt.Sprintf("%d of %d WebSocket probes failed; endpoints could not be fully evaluated.", m.probeErrCount, m.probeCount),
			})
		} else if m.probeCount > 0 {
			m.results = append(m.results, WebSocketProbingResult{
				Target: m.Target,
				Status: "secure",
				Detail: "All WebSocket endpoints rejected the spoofed-Origin handshake.",
			})
		}
	}
	res := make([]WebSocketProbingResult, len(m.results))
	copy(res, m.results)
	m.Mu.Unlock()
	return res, ctx.Err()
}

// wsUpgradeRequest issues a WebSocket handshake request over the HTTP/1.1-only
// client. An empty origin omits the Origin header (control probe). With
// useCookies the module's harvested session cookies are attached to the
// handshake — the attach point for the authed CSWSH variant.
func (m *WebSocketProbing) wsUpgradeRequest(ctx context.Context, httpURL, origin string, useCookies bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", httpURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if useCookies {
		m.AttachSessionCookies(req, InputVector{})
	}
	return m.http11Client.Do(req)
}

// testWebSocket probes one endpoint. Two verdict paths, layered:
//
//  1. Unauthenticated (module holds no cookies) — the original control:
//     spoofed-Origin 101 vs a no-Origin 101 for the same endpoint means
//     anonymous and inconclusive; spoofed-Origin 101 with a rejected
//     no-Origin control is confirmed CSWSH.
//  2. Authenticated (module holds cookies) — authed variant: a spoofed-Origin
//     upgrade that succeeds with cookies while the same probe without cookies
//     is rejected means the endpoint gates on the session; the successful
//     spoofed-Origin handshake is cookie-backed CSWSH. The no-Origin control
//     still runs and its verdict takes precedence (never deleted), so an
//     endpoint that rejects no-Origin entirely confirms via the original path.
func (m *WebSocketProbing) testWebSocket(ctx context.Context, endpoint string) {
	httpURL := m.Target + endpoint
	if strings.HasPrefix(endpoint, "ws://") || strings.HasPrefix(endpoint, "wss://") {
		httpURL = endpoint
	}

	m.Mu.Lock()
	m.probeCount++
	m.Mu.Unlock()

	hasCookies := m.BaseModule.GetCookies() != ""

	probeResp, err := m.wsUpgradeRequest(ctx, httpURL, "http://evil.com", hasCookies)
	if err != nil {
		m.Mu.Lock()
		m.probeErrCount++
		m.Mu.Unlock()
		return
	}
	defer probeResp.Body.Close()

	if probeResp.StatusCode != http.StatusSwitchingProtocols {
		return
	}

	// Control probe without an Origin header: public anonymous endpoints
	// return 101 for any Origin. A 101 without origin validation cannot
	// establish CSWSH impact on its own.
	controlResp, err := m.wsUpgradeRequest(ctx, httpURL, "", hasCookies)
	if err != nil {
		m.Mu.Lock()
		m.results = append(m.results, WebSocketProbingResult{
			Target: m.Target,
			Status: "inconclusive",
			Detail: fmt.Sprintf("WebSocket endpoint accepted spoofed Origin at %s, but the no-Origin control request failed: %v", httpURL, err),
		})
		m.Mu.Unlock()
		return
	}
	defer controlResp.Body.Close()

	if controlResp.StatusCode == http.StatusSwitchingProtocols {
		// The no-Origin control succeeded: the original unauth-only verdict
		// path reports inconclusive. With a session attached, layer the
		// authed variant — confirm only if the unauthenticated spoofed-Origin
		// probe is rejected, proving the endpoint gates on the session the
		// spoofed-Origin handshake just consumed.
		if hasCookies {
			unauthResp, err := m.wsUpgradeRequest(ctx, httpURL, "http://evil.com", false)
			if err == nil {
				defer unauthResp.Body.Close()
				if unauthResp.StatusCode != http.StatusSwitchingProtocols {
					m.Mu.Lock()
					m.RecordPoC(probeResp.Request, nil, fmt.Sprintf("CSWSH Vulnerability (authenticated session; spoofed-Origin upgrade succeeds with cookies while the unauthenticated probe is rejected) at: %s", httpURL))
					m.results = append(m.results, WebSocketProbingResult{
						Target: m.Target,
						Status: "vulnerable",
						Detail: fmt.Sprintf("Authenticated WebSocket endpoint accepted a spoofed-Origin upgrade with the harvested session while the same probe without cookies was rejected: %s", httpURL),
					})
					m.Mu.Unlock()
					return
				}
			}
			m.Mu.Lock()
			m.results = append(m.results, WebSocketProbingResult{
				Target: m.Target,
				Status: "inconclusive",
				Detail: fmt.Sprintf("WebSocket endpoint at %s accepts upgrades regardless of Origin; the session is not required, so cross-Site WebSocket Hijacking impact could not be confirmed.", httpURL),
			})
			m.Mu.Unlock()
			return
		}
		m.Mu.Lock()
		m.results = append(m.results, WebSocketProbingResult{
			Target: m.Target,
			Status: "inconclusive",
			Detail: fmt.Sprintf("WebSocket endpoint at %s accepts upgrades regardless of Origin; module holds no session credentials, so cross-Site WebSocket Hijacking impact could not be confirmed.", httpURL),
		})
		m.Mu.Unlock()
		return
	}

	m.Mu.Lock()
	m.RecordPoC(probeResp.Request, nil, fmt.Sprintf("CSWSH Vulnerability (Accepts spoofed Origin, rejects no-Origin control) at: %s", httpURL))
	m.results = append(m.results, WebSocketProbingResult{
		Target: m.Target,
		Status: "vulnerable",
		Detail: fmt.Sprintf("WebSocket endpoint accepted connection with spoofed Origin while rejecting the no-Origin control: %s", httpURL),
	})
	m.Mu.Unlock()
}

func init() {
	RegisterModule("websocket_vulnerability_probing", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		target := PayloadString(payload, "url", "")
		onLog(fmt.Sprintf("Starting WebSocketProbing on: %s", target))
		tester := NewWebSocketProbing(target)
		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}
