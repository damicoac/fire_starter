package core

import (
	"context"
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
	name     string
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
	Status  int
	Body    string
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

	jobs := make(chan string, len(spec.payloads))
	for _, p := range spec.payloads {
		jobs <- p
	}
	close(jobs)

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		attempted atomic.Int64
		failed    atomic.Int64
	)

	threads := maxThreads
	if threads < 1 {
		threads = 1
	}

	for range threads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for payload := range jobs {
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
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		<-done
		stats.Attempted = attempted.Load()
		stats.Failed = failed.Load()
		return stats, ctx.Err()
	}

	stats.Attempted = attempted.Load()
	stats.Failed = failed.Load()
	return stats, nil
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
		return &markerProbeHit{Payload: payload, Request: req, Status: resp.StatusCode, Body: body}, probeFailed
	}
	return nil, probeFailed
}
