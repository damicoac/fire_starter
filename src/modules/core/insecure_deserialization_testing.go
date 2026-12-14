package core

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync/atomic"
)


// insecureDeserializationTesting executes the insecure_deserialization_testing security technique.
type insecureDeserializationTesting struct {
	BaseModule
	results []ProbeResult

	attemptedProbes int64
	failedProbes    int64
}

// newInsecureDeserializationTesting creates a new instance.
func newInsecureDeserializationTesting(target string) *insecureDeserializationTesting {
	return &insecureDeserializationTesting{
		BaseModule: newProbeBase(5, target),
	}
}

type deserializationPayload struct {
	name    string
	payload string
	cookie  string
}

var desPayloads = []deserializationPayload{
	{"PHP Object", `O:4:"User":2:{s:8:"username";s:5:"admin";s:8:"is_admin";b:1;}`, "session"},
	{"Java Magic Byte", "rO0ABXNyAApzZXJpYWxpemVk", "JSESSIONID"}, // Base64 of Java magic bytes AC ED 00 05
	{"Python Pickle", "gASVIQAAAAAAAACMBXBvc2l4lIwGc3lzdGVtlJOUjAJoaZGUhZRSlC4=", "session"},
}

// deserializationMarkers lists signatures for deserialization stack traces or
// errors. The Java set includes the exceptions a corrupt/garbled probe stream
// typically produces, not only the full readObject frame leak.
var deserializationMarkers = []string{
	"java.io.ObjectInputStream",
	"java.io.StreamCorruptedException",
	"java.io.InvalidClassException",
	"java.lang.ClassCastException",
	"unserialize(): Error",
	"_pickle.UnpicklingError",
}

func desBodyContainsMarker(body string) bool {
	return containsAnyToken(body, deserializationMarkers)
}

func (m *insecureDeserializationTesting) Execute(ctx context.Context) ([]ProbeResult, error) {
	m.Mu.Lock()
	m.results = make([]ProbeResult, 0)
	m.Mu.Unlock()

	err := runPool(ctx, m.MaxThreads, desPayloads, func(payload deserializationPayload) {
		m.testPayload(ctx, payload)
	})
	m.appendInconclusiveIfAllProbesFailed()
	if err != nil {
		return m.results, err
	}
	return m.results, nil
}

// appendInconclusiveIfAllProbesFailed emits an inconclusive summary row when
// every probe request failed, so an unreachable target is never reported as a
// clean scan.
func (m *insecureDeserializationTesting) appendInconclusiveIfAllProbesFailed() {
	m.Mu.Lock()
	defer m.Mu.Unlock()
	if len(m.results) > 0 {
		return
	}
	appendAllProbesFailedRow(&m.results, m.Target,
		formatEvidenceDetail(EvidenceWeak, "All deserialization probes failed with transport errors or HTTP error responses; target reachability could not be established."),
		atomic.LoadInt64(&m.attemptedProbes), atomic.LoadInt64(&m.failedProbes))
}

func (m *insecureDeserializationTesting) testPayload(ctx context.Context, p deserializationPayload) {
	atomic.AddInt64(&m.attemptedProbes, 1)

	// Baseline GET with a benign cookie value on the same cookie: framework
	// error markers can appear in ordinary pages (javadoc, dependency listings,
	// unrelated tracebacks), so a marker must be absent from the baseline
	// before it counts as deserialization proof.
	baseReq, err := http.NewRequestWithContext(ctx, "GET", m.Target, nil)
	if err != nil {
		atomic.AddInt64(&m.failedProbes, 1)
		return
	}
	baseReq.Header.Set("Cookie", fmt.Sprintf("%s=%s", p.cookie, "probe"))
	baseResp, err := m.Client.Do(baseReq)
	if err != nil {
		atomic.AddInt64(&m.failedProbes, 1)
		return
	}
	baseBytes, err := ReadBoundedBody(baseResp.Body, MaxResponseBodyBytes)
	baseResp.Body.Close()
	if err != nil {
		atomic.AddInt64(&m.failedProbes, 1)
		return
	}
	baseStr := string(baseBytes)

	req, err := http.NewRequestWithContext(ctx, "GET", m.Target, nil)
	if err != nil {
		atomic.AddInt64(&m.failedProbes, 1)
		return
	}

	// Inject serialized object into a common session cookie. The payload is
	// URL-encoded so separators such as `;`, `=` and `+` inside the serialized
	// object survive server-side cookie parsing.
	req.Header.Set("Cookie", fmt.Sprintf("%s=%s", p.cookie, url.QueryEscape(p.payload)))

	resp, err := m.Client.Do(req)
	if err != nil {
		atomic.AddInt64(&m.failedProbes, 1)
		return
	}
	defer resp.Body.Close()

	// A 4xx/5xx response alone is not proof of processing, so it counts as an
	// unusable probe; judging still proceeds in case the error body leaks a
	// deserialization stack trace (results short-circuit the summary below).
	if resp.StatusCode >= http.StatusBadRequest {
		atomic.AddInt64(&m.failedProbes, 1)
	}

	bodyBytes, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		atomic.AddInt64(&m.failedProbes, 1)
		return
	}
	bodyStr := string(bodyBytes)

	// Check for deserialization stack traces or errors; the marker must be
	// absent from the benign baseline response before it counts.
	if desBodyContainsMarker(bodyStr) && !desBodyContainsMarker(baseStr) {
		m.Mu.Lock()
		summary := "Insecure deserialization vulnerability detected using " + p.name
		detail := formatEvidenceDetail(EvidenceConfirmed, summary)
		m.RecordPoC(req, nil, detail)
		m.results = append(m.results, ProbeResult{
			Target: m.Target,
			Status: statusFromEvidence(EvidenceConfirmed, false),
			Detail: detail,
		})
		m.Mu.Unlock()
	}
}

func init() {
	registerSimpleModule("insecure_deserialization_testing", "InsecureDeserializationTesting", newInsecureDeserializationTesting)
}
