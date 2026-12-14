package core

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
)

// markerInjectionSpec describes one marker-injection campaign: a fixed payload
// list appended to every existing query parameter of the target URL (or set on
// the fallback parameters when the URL carries no query at all), judged by a
// payload-specific marker against a payload-free baseline.
type markerInjectionSpec struct {
	payloads []string

	// isMarker reports whether a probe body carries the technique's execution
	// or error marker for the given payload. It receives the raw (not
	// lowercased) body; specs that judge case-insensitively lowercase inside
	// the predicate.
	isMarker func(body, payload string) bool

	// baselineMarker reports whether the payload-free baseline body already
	// carries the marker. Such a baseline suppresses every hit: a page that
	// quotes the marker on its own is not injection evidence. When nil,
	// isMarker(body, "") is used.
	baselineMarker func(body string) bool

	// paramFallbacks are each set to the payload when the target URL has no
	// query parameters at all.
	paramFallbacks []string

	// httpErrorFailsProbe counts a 4xx/5xx probe response as a failed probe
	// while still judging its body for markers (SSI semantics: an error page
	// is an unusable probe, but leaked marker content still counts).
	httpErrorFailsProbe bool
}

// markerProbeHit is one judged payload probe whose body carried a
// baseline-absent marker. Request is the built probe request, suitable for
// RecordPoC.
type markerProbeHit struct {
	Payload string
	Request *http.Request
}

// markerInjectionStats aggregates one campaign: the baseline-absent marker
// hits, the attempted/failed probe counters, and whether the payload-free
// baseline could be fetched.
type markerInjectionStats struct {
	Hits       []markerProbeHit
	Attempted  int64
	Failed     int64
	BaselineOK bool
}

// runMarkerInjection executes the marker-injection skeleton shared by the
// xpath/ldap/ssi modules: one payload-free baseline fetch up front, then a
// MaxThreads worker pool probing every payload appended to the target's query
// parameters. A hit is recorded only when the probe body carries the marker
// AND the baseline body does not already carry it (baseline-absent rule).
//
// When the baseline fetch fails, no probes run: the differential judgment is
// impossible, and callers report their own baseline-failed row.
func runMarkerInjection(ctx context.Context, client *http.Client, maxThreads int, target *url.URL, spec markerInjectionSpec) (markerInjectionStats, error) {
	var stats markerInjectionStats

	baselineBody, baselineOK := FetchBody(ctx, client, target.String())
	stats.BaselineOK = baselineOK
	if !baselineOK {
		return stats, nil
	}

	baselineMarker := spec.baselineMarker
	if baselineMarker == nil {
		baselineMarker = func(body string) bool { return spec.isMarker(body, "") }
	}

	var (
		mu        sync.Mutex
		attempted atomic.Int64
		failed    atomic.Int64
	)

	if err := runPool(ctx, maxThreads, spec.payloads, func(payload string) {
		select {
		case <-ctx.Done():
			return
		default:
		}
		attempted.Add(1)
		hit, probeFailed := runMarkerProbe(ctx, client, target, spec, baselineMarker, baselineBody, payload)
		if probeFailed {
			failed.Add(1)
		}
		if hit != nil {
			mu.Lock()
			stats.Hits = append(stats.Hits, *hit)
			mu.Unlock()
		}
	}); err != nil {
		stats.Attempted = attempted.Load()
		stats.Failed = failed.Load()
		return stats, err
	}

	stats.Attempted = attempted.Load()
	stats.Failed = failed.Load()
	return stats, nil
}

// runMarkerInjectionModule executes a marker-injection campaign and converts
// the stats into the shared probe-row shape: a baseline-failed inconclusive
// row (early return), one vulnerable row per baseline-absent hit (its PoC
// recorded under m.Mu), the run error, and an all-probes-failed inconclusive
// row. technique is the display noun used in the row details ("XPath",
// "LDAP"); target is passed explicitly (module structs own their Target
// field). Rows stay non-nil even when empty, matching the module results
// slices.
func runMarkerInjectionModule(ctx context.Context, m *BaseModule, target string, spec markerInjectionSpec, technique string) ([]ProbeResult, error) {
	rows := []ProbeResult{}

	parsedURL, err := url.Parse(target)
	if err != nil {
		return rows, err
	}

	stats, runErr := runMarkerInjection(ctx, m.Client, m.MaxThreads, parsedURL, spec)

	if !stats.BaselineOK {
		m.Mu.Lock()
		rows = append(rows, ProbeResult{
			Target: target,
			Status: statusFromEvidence(EvidenceWeak, false),
			Detail: formatEvidenceDetail(EvidenceWeak, fmt.Sprintf("Baseline request failed (transport or read error); %s injection could not be assessed.", technique)),
		})
		m.Mu.Unlock()
		return rows, nil
	}

	m.Mu.Lock()
	for _, hit := range stats.Hits {
		detail := formatEvidenceDetail(EvidenceConfirmed, fmt.Sprintf("%s Injection detected via error signature with payload: %s", technique, hit.Payload))
		m.RecordPoC(hit.Request, nil, detail)
		rows = append(rows, ProbeResult{
			Target: target,
			Status: statusFromEvidence(EvidenceConfirmed, false),
			Detail: detail,
		})
	}
	m.Mu.Unlock()

	if runErr != nil {
		return rows, runErr
	}

	if stats.Attempted > 0 && stats.Failed >= stats.Attempted {
		m.Mu.Lock()
		rows = append(rows, ProbeResult{
			Target: target,
			Status: statusFromEvidence(EvidenceWeak, false),
			Detail: formatEvidenceDetail(EvidenceWeak, fmt.Sprintf("All %d probes failed (request or transport errors); %s injection could not be assessed.", stats.Attempted, technique)),
		})
		m.Mu.Unlock()
	}
	return rows, nil
}

// runMarkerProbe sends one payload probe and judges it against the payload-free
// baseline. probeFailed marks an unusable probe (request build, transport, or
// body read error, plus 4xx/5xx responses for specs with
// httpErrorFailsProbe). A nil hit with probeFailed=false means the probe
// succeeded but surfaced no baseline-absent marker.
func runMarkerProbe(ctx context.Context, client *http.Client, target *url.URL, spec markerInjectionSpec, baselineMarker func(string) bool, baselineBody, payload string) (*markerProbeHit, bool) {
	query := target.Query()
	testURL := *target
	if len(query) > 0 {
		for key, vals := range query {
			for i, val := range vals {
				query[key][i] = val + payload
			}
		}
		testURL.RawQuery = query.Encode()
	} else {
		for _, param := range spec.paramFallbacks {
			query.Add(param, payload)
		}
		testURL.RawQuery = query.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, "GET", testURL.String(), nil)
	if err != nil {
		return nil, true
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, true
	}
	defer resp.Body.Close()

	// For specs that count HTTP error responses as unusable probes, the
	// failure is tallied but judging still proceeds in case the error body
	// leaks marker content.
	probeFailed := spec.httpErrorFailsProbe && resp.StatusCode >= http.StatusBadRequest

	bodyBytes, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		return nil, true
	}
	body := string(bodyBytes)

	// A page whose payload-free baseline already carries the marker cannot be
	// claimed via payload reflection.
	if baselineMarker(baselineBody) {
		return nil, probeFailed
	}

	if spec.isMarker(body, payload) {
		return &markerProbeHit{Payload: payload, Request: req}, probeFailed
	}
	return nil, probeFailed
}
