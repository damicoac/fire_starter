package core_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// runAPISpecDiscovery executes the registered module against srv and decodes
// its result rows.
func runAPISpecDiscovery(t *testing.T, srv *httptest.Server) []map[string]any {
	t.Helper()
	resultJSON, _ := runRegisteredModule(t, "api_spec_discovery", map[string]any{"url": srv.URL})
	var output map[string]any
	if err := json.Unmarshal([]byte(resultJSON), &output); err != nil {
		t.Fatalf("result JSON invalid: %v", err)
	}
	raw, _ := json.Marshal(output["api_spec_discovery_results"])
	var results []map[string]any
	if err := json.Unmarshal(raw, &results); err != nil && string(raw) != "null" {
		t.Fatalf("results not a list: %v", err)
	}
	return results
}

func findAPISpecRowByDetail(t *testing.T, results []map[string]any, substr string) map[string]any {
	t.Helper()
	for _, r := range results {
		if strings.Contains(fmt.Sprint(r["detail"]), substr) {
			return r
		}
	}
	return nil
}

const apiSpecTestDoc = `{
  "openapi": "3.0.0",
  "info": {"title": "Test API", "version": "1.0"},
  "paths": {
    "/pets": {"get": {"tags": ["pets"], "parameters": [{"name": "limit", "in": "query"}]}},
    "/users": {"post": {"tags": ["users", "admin"]}}
  }
}`

func TestAPISpecDiscovery_InventoryAndTagSummary(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			// Root page carries a spec link outside the fixed probe list,
			// exercising the root-page link-scan discovery seam.
			fmt.Fprint(w, `<html><body><a href="/static/openapi.yaml">API docs</a></body></html>`)
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, apiSpecTestDoc)
		case "/static/openapi.yaml":
			// YAML spec: exposure is reported without full parsing.
			fmt.Fprint(w, "openapi: 3.0.0\ninfo:\n  title: Y\npaths:\n  /y: {}\n")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	results := runAPISpecDiscovery(t, srv)

	jsonRow := findAPISpecRowByDetail(t, results, "/openapi.json")
	if jsonRow == nil || !strings.Contains(fmt.Sprint(jsonRow["detail"]), "Test API") {
		t.Fatalf("expected spec-exposed row for /openapi.json, got: %v", results)
	}
	if jsonRow["status"] != "informational" {
		t.Fatalf("expected informational status, got: %v", jsonRow)
	}
	if jsonRow["path"] != srv.URL+"/openapi.json" {
		t.Fatalf("expected spec path in row, got: %v", jsonRow)
	}

	petsRow := findAPISpecRowByDetail(t, results, "GET /pets")
	if petsRow == nil || !strings.Contains(fmt.Sprint(petsRow["detail"]), "limit") {
		t.Fatalf("expected GET /pets inventory row with param limit, got: %v", results)
	}
	if findAPISpecRowByDetail(t, results, "POST /users") == nil {
		t.Fatalf("expected POST /users inventory row, got: %v", results)
	}

	tagRow := findAPISpecRowByDetail(t, results, "Tag summary")
	if tagRow == nil {
		t.Fatalf("expected tag summary row, got: %v", results)
	}
	for _, want := range []string{"admin=1", "pets=1", "users=1"} {
		if !strings.Contains(fmt.Sprint(tagRow["detail"]), want) {
			t.Fatalf("tag summary missing %s: %v", want, tagRow)
		}
	}

	yamlRow := findAPISpecRowByDetail(t, results, "yaml")
	if yamlRow == nil || !strings.Contains(fmt.Sprint(yamlRow["path"]), "/static/openapi.yaml") {
		t.Fatalf("expected yaml-exposed row discovered from the root link, got: %v", results)
	}

	if findAPISpecRowByDetail(t, results, "No API specification") != nil {
		t.Fatalf("no-specs row must not appear when specs were found: %v", results)
	}
}

func TestAPISpecDiscovery_NoSpecsSingleRow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><body>no specs here</body></html>`)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	results := runAPISpecDiscovery(t, srv)

	if len(results) != 1 {
		t.Fatalf("expected exactly the no-specs row, got: %v", results)
	}
	if !strings.Contains(fmt.Sprint(results[0]["detail"]), "No API specification documents discovered") {
		t.Fatalf("unexpected no-specs row: %v", results[0])
	}
	if results[0]["status"] != "informational" {
		t.Fatalf("expected informational status, got: %v", results[0])
	}
}

func TestAPISpecDiscovery_TransportFailureInconclusive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	_ = srv.URL
	srv.Close() // every probe now fails at the transport level

	results := runAPISpecDiscovery(t, srv)

	if len(results) != 1 {
		t.Fatalf("expected exactly one inconclusive row, got: %v", results)
	}
	if results[0]["status"] != "inconclusive" {
		t.Fatalf("expected inconclusive status on transport failure, got: %v", results[0])
	}
}
