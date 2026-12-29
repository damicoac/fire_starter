package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fire_starter/src/api"
	"fire_starter/src/matrix"
)

// Happy path: a running scan's POST rows land in the queue and GET lists
// them ascending; messages are trimmed.
func TestScanSteerRoundTrip(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	h := srv.Handler()
	seedMemoryScan(srv, "steer-scan", nil)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/scans/steer-scan/steer", strings.NewReader(`{"message":"focus on auth endpoints"}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("steer = %d (%q), want 202", rec.Code, rec.Body.String())
	}
	var row api.SteeringMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &row); err != nil || row.ID == 0 || row.Message != "focus on auth endpoints" || row.ScanID != "steer-scan" || row.CreatedAt == "" {
		t.Fatalf("202 body = %q (row=%+v err=%v)", rec.Body.String(), row, err)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/scans/steer-scan/steer", strings.NewReader(`{"message":"  watch for rate limits  "}`)))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("second steer = %d (%q), want 202", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scans/steer-scan/steer", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d (%q), want 200", rec.Code, rec.Body.String())
	}
	var list struct {
		Messages []api.SteeringMessage `json:"messages"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v (%q)", err, rec.Body.String())
	}
	if len(list.Messages) != 2 {
		t.Fatalf("messages = %+v, want 2 rows", list.Messages)
	}
	if list.Messages[0].Message != "focus on auth endpoints" || list.Messages[1].Message != "watch for rate limits" {
		t.Fatalf("messages not trimmed/ordered: %+v", list.Messages)
	}
	if list.Messages[0].ID >= list.Messages[1].ID {
		t.Fatalf("ids not ascending: %+v", list.Messages)
	}
}

// Non-running scans are refused for POST (memory terminal and store-only
// rows alike — store-only scans are never running) but their history stays
// listable.
func TestScanSteerNotRunning(t *testing.T) {
	srv, _, _, st := newStoreTestServer(t)
	h := srv.Handler()
	seedMemoryScan(srv, "term-scan", func(sc *scan) { sc.status = api.StatusFinished })
	if err := st.CreateScan(matrix.StoredScan{
		ID: "stored-only", Target: "http://stored.example", Status: string(api.StatusRunning),
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/scans/term-scan/steer", strings.NewReader(`{"message":"late"}`)))
	if rec.Code != http.StatusConflict || bodyMap(t, rec.Body.String())["error"] != "scan is not running" {
		t.Fatalf("terminal steer = (%d, %q), want 409", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/scans/stored-only/steer", strings.NewReader(`{"message":"late"}`)))
	if rec.Code != http.StatusConflict || bodyMap(t, rec.Body.String())["error"] != "scan is not running" {
		t.Fatalf("store-only steer = (%d, %q), want 409", rec.Code, rec.Body.String())
	}
	// GET stays listable (audit trail) even for terminal scans.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scans/term-scan/steer", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != `{"messages":[]}`+"\n" {
		t.Fatalf("terminal list = (%d, %q), want 200 with empty list", rec.Code, rec.Body.String())
	}
}

func TestScanSteerValidation(t *testing.T) {
	srv, _, _, _ := newStoreTestServer(t)
	h := srv.Handler()
	seedMemoryScan(srv, "v-scan", nil)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/scans/no-such-scan/steer", strings.NewReader(`{"message":"x"}`)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown scan = %d, want 404", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/scans/v-scan/steer", strings.NewReader(`{"message":"   "}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("blank message = %d (%q), want 400", rec.Code, rec.Body.String())
	}
	oversized := `{"message":"` + strings.Repeat("x", 4097) + `"}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/scans/v-scan/steer", strings.NewReader(oversized)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized message = %d, want 400", rec.Code)
	}
	// Body over the 16 KiB byte cap is rejected by MaxBytesReader before
	// the rune cap can apply.
	bodyTooBig := `{"message":"` + strings.Repeat("x", steerMaxBytes) + `"}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/scans/v-scan/steer", strings.NewReader(bodyTooBig)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("oversized body = %d, want 400", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scans/no-such-scan/steer", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown scan list = %d, want 404", rec.Code)
	}
}

// Steering needs a store (the queue is DB-backed); a store-less server
// refuses with 503 even for running memory scans.
func TestScanSteerNoStore(t *testing.T) {
	srv, _, _ := newTestServer(t)
	h := srv.Handler()
	seedMemoryScan(srv, "ns-scan", nil)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/scans/ns-scan/steer", strings.NewReader(`{"message":"x"}`)))
	if rec.Code != http.StatusServiceUnavailable || bodyMap(t, rec.Body.String())["error"] != "store not configured" {
		t.Fatalf("no-store steer = (%d, %q), want 503", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/scans/ns-scan/steer", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no-store list = %d, want 503", rec.Code)
	}
}
