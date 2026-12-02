package core

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// blbCrawlablePage is the HTML a crawl entry page serves so the module's
// crawler discovers the planted business-logic endpoint.
func blbCrawlablePage(link string) string {
	return `<html><body><a href="` + link + `">Continue</a></body></html>`
}

func TestBusinessLogicBypass_Execute(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, blbCrawlablePage("/api/checkout/complete"))
		case r.Method == http.MethodGet:
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `<html><body>checkout step</body></html>`)
		case r.Method == http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			// The control POST carries the invalidated prerequisite
			// field: the endpoint rejects it.
			if strings.Contains(string(body), "firestarter_prerequisite") {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error": "invalid prerequisite"}`)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"status": "success", "order": "123"}`)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = io.WriteString(w, `{"detail": "method not allowed"}`)
		}
	}))
	defer ts.Close()

	module := NewBusinessLogicBypass(ts.URL)
	ctx := context.Background()
	result, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	if len(result) == 0 {
		t.Fatal("Expected results, got none")
	}
	if result[0].Status != "vulnerable" {
		t.Fatalf("Expected vulnerable status, got %q", result[0].Status)
	}
}

func TestBusinessLogicBypass_Execute_CanceledContext(t *testing.T) {
	module := NewBusinessLogicBypass("http://example.com")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, _ = module.Execute(ctx)
}

func TestBusinessLogicBypass_Execute_NoVulnerability(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error": "no active cart"}`)
	}))
	defer ts.Close()

	module := NewBusinessLogicBypass(ts.URL)
	ctx := context.Background()
	res, _ := module.Execute(ctx)
	// The crawl discovers nothing and every endpoint is explicitly denied:
	// a single summary row, no findings.
	if len(res) != 1 {
		t.Fatalf("Expected exactly 1 summary result, got %d", len(res))
	}
	if res[0].Status != "inconclusive" {
		t.Fatalf("Expected inconclusive summary status, got %q", res[0].Status)
	}
}

func TestBusinessLogicBypass_NegativePhrasingIgnored(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.URL.Path == "/" {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, blbCrawlablePage("/checkout/complete"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `<html><body>checkout step</body></html>`)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status": "Operation not successful", "error": "Order was not confirmed"}`)
	}))
	defer ts.Close()

	module := NewBusinessLogicBypass(ts.URL)
	ctx := context.Background()
	res, _ := module.Execute(ctx)
	// Negative phrasing on 2xx counts as an explicit denial; expect only the
	// summary row, no vulnerable finding.
	if len(res) != 1 {
		t.Fatalf("Expected exactly 1 summary result, got %d", len(res))
	}
	if res[0].Status != "inconclusive" {
		t.Fatalf("Expected inconclusive summary status, got %q", res[0].Status)
	}
}

func TestBusinessLogicBypass_UniformSuccessBodyNotConfirmed(t *testing.T) {
	// Marketing-style success text on every request (same body for the probe
	// and the control POST) must not be confirmed as a bypass: the differential
	// cannot distinguish the direct hit from the control response.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet && r.URL.Path == "/" {
			_, _ = io.WriteString(w, blbCrawlablePage("/checkout/complete")+`<html><body>Read our customer Success Stories and see confirmed case studies!</body></html>`)
			return
		}
		_, _ = io.WriteString(w, `<html><body>Read our customer Success Stories and see confirmed case studies!</body></html>`)
	}))
	defer ts.Close()

	module := NewBusinessLogicBypass(ts.URL)
	ctx := context.Background()
	res, _ := module.Execute(ctx)
	for _, r := range res {
		if r.Status == "vulnerable" {
			t.Errorf("Expected static success-text page to not be flagged, got: %s", r.Detail)
		}
	}
}

func TestBusinessLogicBypass_UnsuccessfulIsNotASuccessMarker(t *testing.T) {
	// "unsuccessful" contains "success" as a substring; word-bounded matching
	// must keep this an explicit denial instead of a completed step.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			if r.URL.Path == "/" {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, blbCrawlablePage("/order/confirm"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `<html><body>confirm step</body></html>`)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status": "unsuccessful", "detail": "payment was reversed"}`)
	}))
	defer ts.Close()

	module := NewBusinessLogicBypass(ts.URL)
	ctx := context.Background()
	res, _ := module.Execute(ctx)
	if len(res) != 1 {
		t.Fatalf("Expected exactly 1 summary result for unsuccessful bodies, got %d", len(res))
	}
	if res[0].Status == "vulnerable" {
		t.Fatalf("\"unsuccessful\" must not satisfy the success marker, got %#v", res[0])
	}
	if res[0].Status != "inconclusive" {
		t.Fatalf("Expected inconclusive summary status, got %q", res[0].Status)
	}
}

func TestBusinessLogicBypass_TamperPriceZeroConfirmed(t *testing.T) {
	// A planted /api/checkout form with an observed price parameter: the
	// endpoint accepts the order only when price is tampered to 0.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, blbCrawlablePage("/api/checkout"))
		case r.Method == http.MethodGet && r.URL.Path == "/api/checkout":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `<html><body><form method="post" action="/api/checkout">`+
				`<input type="hidden" name="csrf" value="tok123">`+
				`<input type="number" name="price" value="99">`+
				`<input type="number" name="qty" value="2">`+
				`</form></body></html>`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/checkout":
			body, _ := io.ReadAll(r.Body)
			values, err := url.ParseQuery(string(body))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"status":"error","detail":"bad form"}`)
				return
			}
			if _, present := values["firestarter_prerequisite"]; present {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error": "invalid prerequisite"}`)
				return
			}
			if values.Get("price") == "0" {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"status":"success","order":"777"}`)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"status":"error","detail":"payment failed"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	module := NewBusinessLogicBypass(ts.URL)
	ctx := context.Background()
	res, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	confirmed := false
	for _, r := range res {
		if r.Status == "vulnerable" && strings.Contains(r.Detail, "price=0") {
			confirmed = true
		}
		if r.Status == "vulnerable" && !strings.Contains(r.Detail, "price=0") {
			t.Errorf("Unexpected vulnerable finding without the price tamper: %s", r.Detail)
		}
	}
	if !confirmed {
		t.Fatalf("Expected a confirmed price=0 tamper finding, got %#v", res)
	}
}

func TestBusinessLogicBypass_NoCandidatesFromCrawl(t *testing.T) {
	// A site whose crawl surfaces no order/checkout-shaped paths or forms
	// must yield the single clean no-candidates row.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, blbCrawlablePage("/about"))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/about" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `<html><body>About us</body></html>`)
			return
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
	}))
	defer ts.Close()

	module := NewBusinessLogicBypass(ts.URL)
	ctx := context.Background()
	res, err := module.Execute(ctx)
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(res) != 1 {
		t.Fatalf("Expected exactly 1 no-candidates row, got %d: %#v", len(res), res)
	}
	if res[0].Status != "inconclusive" {
		t.Fatalf("Expected inconclusive no-candidates status, got %q", res[0].Status)
	}
	if !strings.Contains(res[0].Detail, "No order/checkout/payment endpoints") {
		t.Fatalf("Expected the no-candidates detail, got %q", res[0].Detail)
	}
}
