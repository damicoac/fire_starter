package core

// APISpecDiscovery probes well-known API specification locations and
// spec-looking links harvested from the target's own HTML, then inventories
// what it finds:
//
//   - fixed candidate paths: /openapi.json, /swagger.json,
//     /swagger/v1/swagger.json, /api/openapi.json, /v1/swagger.json,
//     /api-docs, /docs, /redoc, /openapi.yaml;
//   - anchor links from one root-page fetch whose href looks like an
//     OpenAPI/Swagger document (openapi/swagger/api-docs in the path and a
//     .json/.yaml/.yml extension).
//
// Discovery seam: a single root-page fetch plus an anchor link scan is used
// instead of the WebCrawler. The crawler's full breadth-first walk (up to 150
// pages) is disproportionate for harvesting the handful of spec links sites
// actually publish, and the fixed-path probe already covers the common
// locations; one bounded root GET keeps the module deterministic and cheap.
//
// A hit is a 200 response whose body parses as a JSON OpenAPI/Swagger
// document (an "openapi" or "swagger" string plus a "paths" object). YAML
// specs are reported as an informational "spec exposed (yaml)" row WITHOUT
// full parsing: YAML would need a third-party parser dependency, and the
// exposure itself is the finding; the endpoint inventory below stays JSON-only.
//
// Every row is informational — an exposed spec is reconnaissance surface, not
// by itself a vulnerability. Session-aware: cookies are attached to every
// probe so authed specs are reachable.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/html"
)

const (
	// maxAPISpecEndpoints caps the total inventory rows across all specs.
	maxAPISpecEndpoints = 200
	// maxAPISpecCandidates caps probed URLs (fixed paths + crawled links).
	maxAPISpecCandidates = 32
	// maxAPISpecBodyBytes bounds how much of a response is read/analyzed.
	maxAPISpecBodyBytes = 2 * 1024 * 1024
)

// apiSpecFixedPaths are the well-known specification locations probed first.
var apiSpecFixedPaths = []string{
	"/openapi.json",
	"/swagger.json",
	"/swagger/v1/swagger.json",
	"/api/openapi.json",
	"/v1/swagger.json",
	"/api-docs",
	"/docs",
	"/redoc",
	"/openapi.yaml",
}

// apiSpecMethods fixes the inventory method order so rows are deterministic.
var apiSpecMethods = []string{"get", "post", "put", "patch", "delete", "head", "options", "trace"}

// APISpecResult is one finding row of the discovery run.
type APISpecResult struct {
	Target string `json:"target"`
	Path   string `json:"path,omitempty"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// APISpecDiscovery executes the api_spec_discovery technique.
type APISpecDiscovery struct {
	BaseModule
	Target    string
	results   []APISpecResult
	seen      map[string]bool
	endpoints int
}

// NewAPISpecDiscovery creates a new instance of APISpecDiscovery.
func NewAPISpecDiscovery(target string) *APISpecDiscovery {
	return &APISpecDiscovery{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: EnsureHTTPPrefix(target),
	}
}

// Execute probes every candidate URL and inventories parseable specs.
func (m *APISpecDiscovery) Execute(ctx context.Context) ([]APISpecResult, error) {
	m.results = make([]APISpecResult, 0)
	m.seen = make(map[string]bool)
	m.endpoints = 0

	candidates := make([]string, 0, len(apiSpecFixedPaths)+4)
	seenURL := make(map[string]bool)
	addCandidate := func(raw string) {
		if raw == "" || seenURL[raw] || len(candidates) >= maxAPISpecCandidates {
			return
		}
		seenURL[raw] = true
		candidates = append(candidates, raw)
	}
	for _, p := range apiSpecFixedPaths {
		addCandidate(m.Target + p)
	}
	m.collectLinksFromRoot(ctx, addCandidate)

	hadTransportFailure := false
	specsFound := 0
	for _, raw := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if err != nil {
			continue
		}
		m.AttachSessionCookies(req, InputVector{})
		resp, err := m.Client.Do(req)
		if err != nil {
			hadTransportFailure = true
			continue
		}
		body, _, err := ReadBoundedBodyWithTruncation(resp.Body, maxAPISpecBodyBytes)
		resp.Body.Close()
		if err != nil || resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			continue
		}

		if doc, ok := parseJSONAPISpec(body); ok {
			specsFound++
			m.emitSpecSummary(raw, doc)
			m.emitInventory(raw, doc)
		} else if looksLikeYAMLSpec(string(body)) {
			specsFound++
			m.addRow(raw, "informational",
				fmt.Sprintf("API spec exposed (yaml) at %s — YAML specs are reported without full endpoint parsing", raw))
		}
	}

	if specsFound == 0 {
		if hadTransportFailure {
			m.addRow("", statusFromEvidence(EvidenceWeak, false),
				"API spec discovery inconclusive: transport failures contacting the target")
		} else {
			m.addRow("", "informational", "No API specification documents discovered on the target")
		}
	}

	return m.results, nil
}

// collectLinksFromRoot fetches the target root once and adds spec-looking
// anchor hrefs as extra candidates.
func (m *APISpecDiscovery) collectLinksFromRoot(ctx context.Context, add func(string)) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.Target, nil)
	if err != nil {
		return
	}
	m.AttachSessionCookies(req, InputVector{})
	resp, err := m.Client.Do(req)
	if err != nil {
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPISpecBodyBytes))
	resp.Body.Close()
	if err != nil || resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return
	}
	base, err := url.Parse(m.Target)
	if err != nil {
		return
	}
	for _, href := range apiSpecAnchorHrefs(base, string(body)) {
		add(href)
	}
}

// apiSpecAnchorHrefs walks the parsed HTML and resolves anchor hrefs that
// look like OpenAPI/Swagger documents against the base URL.
func apiSpecAnchorHrefs(base *url.URL, body string) []string {
	doc, err := html.Parse(strings.NewReader(body))
	if err != nil {
		return nil
	}
	var out []string
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && strings.EqualFold(n.Data, "a") {
			if href := extractAttr(n.Attr, "href"); href != "" {
				if u, err := base.Parse(href); err == nil && isSpecLikeURL(u.Path) {
					out = append(out, u.String())
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return out
}

// isSpecLikeURL reports whether a path plausibly points at an API spec:
// a .json/.yaml/.yml extension plus an openapi/swagger/api-docs hint.
func isSpecLikeURL(p string) bool {
	lp := strings.ToLower(p)
	if !strings.HasSuffix(lp, ".json") && !strings.HasSuffix(lp, ".yaml") && !strings.HasSuffix(lp, ".yml") {
		return false
	}
	return strings.Contains(lp, "openapi") || strings.Contains(lp, "swagger") || strings.Contains(lp, "api-docs")
}

// parseJSONAPISpec recognizes a JSON OpenAPI/Swagger document: a version
// string under "openapi" or "swagger" plus a "paths" object.
func parseJSONAPISpec(body []byte) (map[string]any, bool) {
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, false
	}
	if _, ok := doc["paths"].(map[string]any); !ok {
		return nil, false
	}
	if v, ok := doc["openapi"].(string); ok && v != "" {
		return doc, true
	}
	if v, ok := doc["swagger"].(string); ok && v != "" {
		return doc, true
	}
	return nil, false
}

// looksLikeYAMLSpec does the minimal YAML-side recognition: a top-level
// openapi/swagger/paths key. It deliberately does not parse the document.
func looksLikeYAMLSpec(body string) bool {
	for _, line := range strings.Split(body, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "openapi:") || strings.HasPrefix(t, "swagger:") || strings.HasPrefix(t, "paths:") {
			return true
		}
	}
	return false
}

// emitSpecSummary reports the exposed JSON spec with its title and version.
func (m *APISpecDiscovery) emitSpecSummary(specURL string, doc map[string]any) {
	title, version := "untitled", "unknown"
	if info, ok := doc["info"].(map[string]any); ok {
		if t, ok := info["title"].(string); ok && t != "" {
			title = t
		}
		if v, ok := info["version"].(string); ok && v != "" {
			version = v
		}
	}
	kind := "Swagger"
	if v, ok := doc["openapi"].(string); ok && v != "" {
		kind = "OpenAPI " + v
	}
	m.addRow(specURL, "informational",
		fmt.Sprintf("API spec exposed (json): %s %s v%s at %s", kind, title, version, specURL))
}

// emitInventory walks every path × method of the spec, emitting one row per
// endpoint (capped at maxAPISpecEndpoints total across all specs, deduped by
// method+path+params so identical endpoints shared between specs appear once)
// and a counts-by-tag summary row when any operation carries tags.
func (m *APISpecDiscovery) emitInventory(specURL string, doc map[string]any) {
	paths, _ := doc["paths"].(map[string]any)
	if len(paths) == 0 {
		return
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)

	tagCounts := map[string]int{}
	truncated := false
inventory:
	for _, p := range sorted {
		ops, _ := paths[p].(map[string]any)
		for _, method := range apiSpecMethods {
			op, _ := ops[method].(map[string]any)
			if op == nil {
				continue
			}
			params := apiSpecParamNames(op)
			sig := method + " " + p + " " + strings.Join(params, ",")
			if m.seen[sig] {
				continue
			}
			if m.endpoints >= maxAPISpecEndpoints {
				truncated = true
				break inventory
			}
			m.seen[sig] = true
			m.endpoints++

			detail := strings.ToUpper(method) + " " + p
			if len(params) > 0 {
				detail += " (params: " + strings.Join(params, ", ") + ")"
			}
			m.addRow(p, "informational", detail)
			for _, tag := range apiSpecTagNames(op) {
				tagCounts[tag]++
			}
		}
	}
	if truncated {
		m.addRow("", "informational",
			fmt.Sprintf("Endpoint inventory truncated at %d endpoints", maxAPISpecEndpoints))
	}
	if len(tagCounts) > 0 {
		tags := make([]string, 0, len(tagCounts))
		for t := range tagCounts {
			tags = append(tags, t)
		}
		sort.Strings(tags)
		parts := make([]string, 0, len(tags))
		for _, t := range tags {
			parts = append(parts, fmt.Sprintf("%s=%d", t, tagCounts[t]))
		}
		m.addRow("", "informational", "Tag summary: "+strings.Join(parts, ", "))
	}
}

// apiSpecParamNames extracts operation parameter names in document order.
func apiSpecParamNames(op map[string]any) []string {
	raw, _ := op["parameters"].([]any)
	names := make([]string, 0, len(raw))
	for _, p := range raw {
		pm, _ := p.(map[string]any)
		if pm == nil {
			continue
		}
		if n, ok := pm["name"].(string); ok && n != "" {
			names = append(names, n)
		}
	}
	return names
}

// apiSpecTagNames extracts operation tag names in document order.
func apiSpecTagNames(op map[string]any) []string {
	raw, _ := op["tags"].([]any)
	tags := make([]string, 0, len(raw))
	for _, t := range raw {
		if s, ok := t.(string); ok && s != "" {
			tags = append(tags, s)
		}
	}
	return tags
}

// addRow appends one deduplicated finding row.
func (m *APISpecDiscovery) addRow(path, status, detail string) {
	m.Mu.Lock()
	defer m.Mu.Unlock()

	key := path + "|" + detail
	if m.seen[key] {
		return
	}
	m.seen[key] = true

	m.results = append(m.results, APISpecResult{
		Target: m.Target,
		Path:   path,
		Status: status,
		Detail: detail,
	})
}

func init() {
	RegisterModule("api_spec_discovery", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		target := PayloadString(payload, "url", PayloadString(payload, "target", ""))
		if target == "" {
			return nil, fmt.Errorf("api_spec_discovery: target url is required")
		}

		module := NewAPISpecDiscovery(target)
		if cookies := PayloadString(payload, "cookies", ""); cookies != "" {
			module.SetCookies(cookies)
		}

		onLog(fmt.Sprintf("Starting api_spec_discovery on: %s (%d fixed paths + root-page link scan)", target, len(apiSpecFixedPaths)))

		return ModuleWrapper{
			Module: module,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return module.Execute(ctx)
			},
		}, nil
	})
}
