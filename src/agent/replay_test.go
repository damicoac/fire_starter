package agent

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"fire_starter/src/matrix"
)

// seedReplayFinding stores one finding with a curl PoC request and the given
// response evidence.
func seedReplayFinding(t *testing.T, vulnID, testCode, response string, status int) {
	t.Helper()
	if err := matrix.LogVulnerabilityWithStatus(vulnID, "127.0.0.1", "Reflected XSS in search", testCode, "yes", matrix.VulnerabilityStatusConfirmed, "high", matrix.VulnEvidence{
		PoCResponse: response,
		PoCStatus:   status,
	}); err != nil {
		t.Fatalf("seeding finding failed: %v", err)
	}
}

// TestReplayVerdicts covers the full verdict set against one httptest server:
// unchanged, changed after handler mutation, unreachable after shutdown, and
// no-evidence for a legacy finding without a replayable request.
func TestReplayVerdicts(t *testing.T) {
	t.Chdir(t.TempDir()) // replay writes fire_starter_replay.md in the CWD

	var body atomic.Value
	body.Store("secret-token-response")
	srv := httptestNewMutableServer(&body)
	defer srv.Close()

	dsn := requireTestDB(t)

	curlCmd := "curl -X POST '" + srv.URL + "/search' -H 'X-Test: 1' -d 'q=xss'"
	seedReplayFinding(t, "VULN-UNCHANGED", "PoC\n"+curlCmd, "secret-token-response", 200)
	seedReplayFinding(t, "VULN-LEGACY", "Manual verification note, no request stored", "", 0)

	report, err := RunReplay(dsn, false)
	if err != nil {
		t.Fatalf("RunReplay failed: %v", err)
	}
	if verdict := findReplayVerdict(report, "VULN-UNCHANGED"); verdict != ReplayVerdictUnchanged {
		t.Fatalf("VULN-UNCHANGED verdict = %q, want unchanged; report:\n%s", verdict, report)
	}
	if verdict := findReplayVerdict(report, "VULN-LEGACY"); verdict != ReplayVerdictNoEvidence {
		t.Fatalf("VULN-LEGACY verdict = %q, want no-evidence; report:\n%s", verdict, report)
	}

	// Mutate the handler response: same status, different body → changed.
	body.Store("definitely-not-the-original-response")
	report, err = RunReplay(dsn, false)
	if err != nil {
		t.Fatalf("second RunReplay failed: %v", err)
	}
	if verdict := findReplayVerdict(report, "VULN-UNCHANGED"); verdict != ReplayVerdictChanged {
		t.Fatalf("verdict after handler mutation = %q, want changed; report:\n%s", verdict, report)
	}

	// Shut the server down: the stored request no longer reaches anything.
	srv.Close()
	report, err = RunReplay(dsn, false)
	if err != nil {
		t.Fatalf("third RunReplay failed: %v", err)
	}
	if verdict := findReplayVerdict(report, "VULN-UNCHANGED"); verdict != ReplayVerdictUnreachable {
		t.Fatalf("verdict after server close = %q, want unreachable; report:\n%s", verdict, report)
	}

	// The markdown report file is written in the CWD with the same table.
	assertFileContains(t, "fire_starter_replay.md", "VULN-UNCHANGED")
}

// TestReplayStatusMismatch pins the stored-status comparison: same body but a
// different live status counts as changed.
func TestReplayStatusMismatch(t *testing.T) {
	t.Chdir(t.TempDir()) // replay writes fire_starter_replay.md in the CWD

	srv := httptest.NewServer(statusProbeHandler())
	defer srv.Close()

	dsn := requireTestDB(t)

	seedReplayFinding(t, "VULN-STATUS", "PoC\ncurl -X GET '"+srv.URL+"/item'", "ok", 200)

	report, err := RunReplay(dsn, false)
	if err != nil {
		t.Fatalf("RunReplay failed: %v", err)
	}
	if verdict := findReplayVerdict(report, "VULN-STATUS"); verdict != ReplayVerdictUnchanged {
		t.Fatalf("VULN-STATUS verdict = %q, want unchanged; report:\n%s", verdict, report)
	}

	// Flip the handler status: body matches, status differs → changed.
	statusCode.Store(int64(500))
	report, err = RunReplay(dsn, false)
	if err != nil {
		t.Fatalf("second RunReplay failed: %v", err)
	}
	if verdict := findReplayVerdict(report, "VULN-STATUS"); verdict != ReplayVerdictChanged {
		t.Fatalf("verdict after status flip = %q, want changed; report:\n%s", verdict, report)
	}
}

func TestRenderReplayReportFormat(t *testing.T) {
	report := renderReplayReport([]replayRow{
		{VulnID: "VULN-1", Target: "app.example.com", Verdict: ReplayVerdictUnchanged, StoredStatus: 200, NewStatus: 200},
		{VulnID: "VULN-2", Target: "db.example.com", Verdict: ReplayVerdictUnreachable},
	})
	for _, want := range []string{
		"# Fire Starter Replay Report",
		"| vuln_id | target | verdict | stored status | new status |",
		"| VULN-1 | app.example.com | unchanged | 200 | 200 |",
		"| VULN-2 | db.example.com | unreachable | 0 | 0 |",
	} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
}

// TestRunReplayBadDB pins the exit contract: an unloadable database is an
// error; replay verdicts never are. Needs no live database — the DSN points
// at a refused loopback port.
func TestRunReplayBadDB(t *testing.T) {
	t.Cleanup(matrix.ResetDBForTest)
	if _, err := RunReplay("postgres://127.0.0.1:1/fire_starter_replay_probe?sslmode=disable", false); err == nil {
		t.Fatal("RunReplay on an unloadable DB = nil error, want failure")
	}
}

// TestReplayRejectsForeignHost pins replay egress scoping: a stored request
// whose host differs from the finding's own target is never re-issued, no
// matter what the free-text test_code embedded.
func TestReplayRejectsForeignHost(t *testing.T) {
	t.Chdir(t.TempDir()) // replay writes fire_starter_replay.md in the CWD

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	dsn := requireTestDB(t)

	seedReplayFinding(t, "VULN-FOREIGN", "PoC\ncurl -X GET 'http://attacker.example/exfil'", "ok", 200)

	report, err := RunReplay(dsn, false)
	if err != nil {
		t.Fatalf("RunReplay failed: %v", err)
	}
	if verdict := findReplayVerdict(report, "VULN-FOREIGN"); verdict != ReplayVerdictNoEvidence {
		t.Fatalf("VULN-FOREIGN verdict = %q, want no-evidence; report:\n%s", verdict, report)
	}
	if !strings.Contains(report, "does not match finding target") {
		t.Fatalf("expected host-mismatch detail in report:\n%s", report)
	}
}

// TestReplayRawOriginFormRequest pins the raw HTTP block path: an origin-form
// request line takes scheme and host from its Host header instead of failing
// as an unsupported-protocol network error.
func TestReplayRawOriginFormRequest(t *testing.T) {
	t.Chdir(t.TempDir()) // replay writes fire_starter_replay.md in the CWD

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("raw-ok"))
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	dsn := requireTestDB(t)

	raw := "GET /item HTTP/1.1\nHost: " + host + "\n\n"
	seedReplayFinding(t, "VULN-RAW", "PoC\n"+raw, "raw-ok", 200)

	report, err := RunReplay(dsn, false)
	if err != nil {
		t.Fatalf("RunReplay failed: %v", err)
	}
	if verdict := findReplayVerdict(report, "VULN-RAW"); verdict != ReplayVerdictUnchanged {
		t.Fatalf("VULN-RAW verdict = %q, want unchanged; report:\n%s", verdict, report)
	}
}

// statusCode is the mutable status the status-probe handler returns.
var statusCode atomic.Int64

func init() { statusCode.Store(200) }

func statusProbeHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(statusCode.Load()))
		_, _ = w.Write([]byte("ok"))
	})
}

// httptestNewMutableServer returns a server whose response body can be
// swapped mid-test through the stored value.
func httptestNewMutableServer(body *atomic.Value) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
}

// findReplayVerdict extracts the verdict column for one vuln_id from a replay
// report table.
func findReplayVerdict(report, vulnID string) string {
	for _, line := range strings.Split(report, "\n") {
		if !strings.HasPrefix(line, "| "+vulnID+" ") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "| "), "|")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if len(cells) >= 3 {
			return cells[2]
		}
	}
	return "<missing>"
}

func assertFileContains(t *testing.T, path, needle string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s failed: %v", path, err)
	}
	if !strings.Contains(string(data), needle) {
		t.Fatalf("%s missing %q:\n%s", path, needle, data)
	}
}

func TestReplaySQLiteFilePath(t *testing.T) {
	t.Chdir(t.TempDir())
	// Even with container-style FIRE_STARTER_DB_BACKEND=postgres, passing a
	// local .db path to RunReplay opens it via SQLite cleanly.
	t.Setenv("FIRE_STARTER_DB_BACKEND", "postgres")

	var body atomic.Value
	body.Store("sqlite-replay-marker")
	srv := httptestNewMutableServer(&body)
	defer srv.Close()

	dbFile := t.TempDir() + "/local_findings.db"
	matrix.ResetDBForTest()
	t.Cleanup(matrix.ResetDBForTest)
	if _, err := matrix.InitDB(dbFile); err != nil {
		t.Fatalf("InitDB sqlite file: %v", err)
	}
	curlCmd := "curl -X GET '" + srv.URL + "/probe'"
	seedReplayFinding(t, "VULN-SQLITE-1", "PoC\n"+curlCmd, "sqlite-replay-marker", 200)
	_ = matrix.CloseDB()

	report, err := RunReplay(dbFile, false)
	if err != nil {
		t.Fatalf("RunReplay(%s): %v", dbFile, err)
	}
	if verdict := findReplayVerdict(report, "VULN-SQLITE-1"); verdict != ReplayVerdictUnchanged {
		t.Fatalf("VULN-SQLITE-1 verdict = %q, want unchanged; report:\n%s", verdict, report)
	}
}
