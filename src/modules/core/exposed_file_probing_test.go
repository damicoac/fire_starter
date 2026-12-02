package core_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// runExposedFileProbing executes the registered module against srv and
// decodes its result rows plus PoC status codes.
func runExposedFileProbing(t *testing.T, srv *httptest.Server) ([]map[string]any, []int) {
	t.Helper()
	resultJSON, pocs := runRegisteredModule(t, "exposed_file_probing", map[string]any{"url": srv.URL})
	var output map[string]any
	if err := json.Unmarshal([]byte(resultJSON), &output); err != nil {
		t.Fatalf("result JSON invalid: %v", err)
	}
	raw, _ := json.Marshal(output["exposed_file_probing_results"])
	var results []map[string]any
	if err := json.Unmarshal(raw, &results); err != nil && string(raw) != "null" {
		t.Fatalf("results not a list: %v", err)
	}
	codes := make([]int, 0, len(pocs))
	for _, poc := range pocs {
		codes = append(codes, poc.StatusCode)
	}
	return results, codes
}

func findExposedRow(t *testing.T, results []map[string]any, path string) map[string]any {
	t.Helper()
	for _, r := range results {
		if r["path"] == path {
			return r
		}
	}
	return nil
}

func TestExposedFileProbing_PlantedEnvConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><body>index</body></html>`)
		case "/.env":
			fmt.Fprint(w, "APP_ENV=production\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	results, pocStatuses := runExposedFileProbing(t, srv)

	envRow := findExposedRow(t, results, "/.env")
	if envRow == nil {
		t.Fatalf("expected a row for /.env, got: %v", results)
	}
	if envRow["status"] != "confirmed" {
		t.Fatalf("expected /.env confirmed, got: %v", envRow)
	}
	if !strings.Contains(fmt.Sprint(envRow["finding"]), "aws_access_key") {
		t.Fatalf("expected aws_access_key secret class in finding: %v", envRow)
	}
	for _, r := range results {
		if r["path"] != "/.env" {
			t.Fatalf("gated candidate must not be rowed: %v", r)
		}
	}
	if len(pocStatuses) != 1 || pocStatuses[0] != http.StatusOK {
		t.Fatalf("expected exactly one PoC with HTTP 200, got: %v", pocStatuses)
	}
}

func TestExposedFileProbing_Soft404TwinYieldsNoRows(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Twin server: every path returns the same 200 body, so every
		// candidate matches the nonexistent-path baseline signature.
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "single page application shell")
	}))
	t.Cleanup(srv.Close)

	results, pocStatuses := runExposedFileProbing(t, srv)
	if len(results) != 0 {
		t.Fatalf("soft-404 twin must yield zero rows, got: %v", results)
	}
	if len(pocStatuses) != 0 {
		t.Fatalf("soft-404 twin must record no PoCs, got: %v", pocStatuses)
	}
}

// A server that denies sensitive paths with 403 (Apache-style "Require all
// denied" while unknown paths 404) must not yield confirmed exposures: the
// file is not readable, and a secret-bearing body is the only 2xx-agnostic
// confirmation path.
func TestExposedFileProbing_DeniedSensitivePathsNotConfirmed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/.env"), strings.HasPrefix(r.URL.Path, "/.git/"),
			strings.HasPrefix(r.URL.Path, "/.svn/"), r.URL.Path == "/.htaccess":
			http.Error(w, "Forbidden", http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	results, pocStatuses := runExposedFileProbing(t, srv)
	for _, r := range results {
		if r["status"] == "confirmed" {
			t.Fatalf("denied (403) sensitive path must not confirm, got: %v", r)
		}
	}
	if len(pocStatuses) != 0 {
		t.Fatalf("denied sensitive paths must record no PoCs, got: %v", pocStatuses)
	}
}

func TestExposedFileProbing_RobotsDiscoveryProbedAndRowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprint(w, "User-agent: *\nDisallow: /admin.html\n")
		case "/admin.html":
			fmt.Fprint(w, "<html><body>internal admin page</body></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	results, pocStatuses := runExposedFileProbing(t, srv)

	robotsRow := findExposedRow(t, results, "/robots.txt")
	if robotsRow == nil || robotsRow["status"] != "informational" {
		t.Fatalf("expected informational robots.txt row, got: %v", robotsRow)
	}
	adminRow := findExposedRow(t, results, "/admin.html")
	if adminRow == nil {
		t.Fatalf("robots-advertised /admin.html must be probed and rowed, got: %v", results)
	}
	if adminRow["status"] != "informational" {
		t.Fatalf("expected informational /admin.html row, got: %v", adminRow)
	}
	if len(pocStatuses) != 0 {
		t.Fatalf("non-secret diverging hits must not record PoCs, got: %v", pocStatuses)
	}
}
