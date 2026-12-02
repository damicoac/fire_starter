package core

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// maxRaceCandidates bounds how many crawl-discovered state-changing endpoints
// are probed in a single run so a wide site map cannot flood the target with
// synchronized volleys.
const maxRaceCandidates = 3

// raceKeywordRe matches URL paths of single-use, state-changing endpoints
// whose enforcement is classically prone to race conditions (coupon
// redemption, voting, funds transfer, withdrawals, likes, redemption).
var raceKeywordRe = regexp.MustCompile(`(?i)coupon|vote|transfer|withdraw|like|redeem`)

// RaceConditionTestingResult holds the result of the RaceConditionTesting module execution.
type RaceConditionTestingResult struct {
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// RaceConditionTesting executes the race_condition_testing security technique.
type RaceConditionTesting struct {
	BaseModule
	Target string
	// Endpoint is the agent-supplied single-use endpoint raced directly when
	// the url payload key is present. When empty, the module discovers
	// state-changing candidates from the Target's crawl surface instead.
	Endpoint string
	// Method, Body and Param carry the payload-supplied request shape for the
	// explicit endpoint (method defaults to POST; body is sent as-is; param
	// names the single-use token field when the agent supplies no body).
	Method  string
	Body    string
	Param   string
	results []RaceConditionTestingResult
}

// NewRaceConditionTesting creates a new instance.
func NewRaceConditionTesting(target string) *RaceConditionTesting {
	return &RaceConditionTesting{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target: EnsureHTTPPrefix(target), // Needs high concurrency for race conditions
	}
}

// resolveRaceTargets picks the endpoints this run races: the explicit
// payload-supplied single-use endpoint when present, otherwise
// crawl-discovered state-changing candidates, falling back to the plain
// target when discovery surfaces nothing.
func (m *RaceConditionTesting) resolveRaceTargets(ctx context.Context) []string {
	if m.Endpoint != "" {
		return []string{m.Endpoint}
	}
	targets := m.discoverRaceTargets(ctx)
	if len(targets) == 0 {
		return []string{m.Target}
	}
	return targets
}

// discoverRaceTargets crawls the target and keeps URLs whose path names a
// state-changing single-use endpoint (form actions and pages alike, both are
// reachable via the crawler).
func (m *RaceConditionTesting) discoverRaceTargets(ctx context.Context) []string {
	crawler := NewWebCrawler(m.Target, nil, 2)
	crawler.MaxThreads = m.MaxThreads
	crawler.SetCookies(m.BaseModule.GetCookies())
	urls, err := crawler.Crawl(ctx)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool, len(urls))
	candidates := make([]string, 0, len(urls))
	for _, u := range urls {
		if len(candidates) >= maxRaceCandidates {
			break
		}
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			continue
		}
		if !raceKeywordRe.MatchString(parsed.Path) {
			continue
		}
		if !seen[u] {
			seen[u] = true
			candidates = append(candidates, u)
		}
	}
	return candidates
}

// raceRequestBody renders the volley's request body and content type. The
// supplied body is sent as-is: when the agent names a single-use param that
// the body already carries (JSON or form), value handling is left untouched —
// identical requests are the point of the volley. When no body is supplied
// but a param is named, a minimal form body carrying that param is built so
// the single-use token still reaches the endpoint.
func (m *RaceConditionTesting) raceRequestBody() (body, contentType string) {
	body = m.Body
	if body == "" && m.Param != "" {
		body = m.Param + "=1"
	}
	if body == "" {
		return "", ""
	}
	contentType = "application/x-www-form-urlencoded"
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		contentType = "application/json"
	}
	return body, contentType
}

func (m *RaceConditionTesting) Execute(ctx context.Context) ([]RaceConditionTestingResult, error) {
	m.results = make([]RaceConditionTestingResult, 0)

	for _, raceURL := range m.resolveRaceTargets(ctx) {
		m.runRace(ctx, raceURL)
	}

	if err := ctx.Err(); err != nil {
		return m.results, err
	}
	return m.results, nil
}

// runRace sends the synchronized volleys against a single endpoint and
// appends the resulting evidence row. The barrier, repro and status
// semantics are unchanged: two consecutive 20-request volleys with a
// reproducing mixed 2xx/4xx outcome are required for confirmation.
func (m *RaceConditionTesting) runRace(ctx context.Context, raceURL string) {
	// We will attempt to send 20 requests in synchronized volleys to see if responses differ.
	numRequests := 20

	requestMethod := m.Method
	if requestMethod == "" {
		requestMethod = http.MethodPost
	}
	requestBody, requestContentType := m.raceRequestBody()

	// fireVolley sends count identical state-changing requests in synchronized
	// volleys and returns the observed status-code counts (excluding uniform
	// noise statuses) plus the number of probes that failed with build or
	// transport errors.
	fireVolley := func(count int) (map[int]int, int) {
		responses := make(map[int]int) // status code counts
		var respMu sync.Mutex
		probeErrors := 0

		for start := 0; start < count; start += m.MaxThreads {
			end := start + m.MaxThreads
			if end > count {
				end = count
			}
			volleySize := end - start

			// Barrier re-armed per volley: every request in the volley waits until all
			// volley members are ready, so the whole volley fires as close together as
			// possible instead of only the first MaxThreads jobs synchronizing.
			var ready sync.WaitGroup
			ready.Add(volleySize)
			release := make(chan struct{})

			var wg sync.WaitGroup
			for i := start; i < end; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ready.Done()
					<-release

					select {
					case <-ctx.Done():
						return
					default:
						var body io.Reader
						if requestBody != "" {
							// Fresh reader per request: every probe sends the
							// identical body.
							body = strings.NewReader(requestBody)
						}
						req, err := http.NewRequestWithContext(ctx, requestMethod, raceURL, body)
						if err != nil {
							respMu.Lock()
							probeErrors++
							respMu.Unlock()
							return
						}
						req.Header.Set("Content-Type", requestContentType)

						resp, err := m.Client.Do(req)
						if err != nil {
							respMu.Lock()
							probeErrors++
							respMu.Unlock()
							return
						}

						respMu.Lock()
						// Exclude statuses that are uniform noise under concurrency (rate
						// limiting, overload, gateway failures) so they cannot manufacture a
						// fabricated mix; 500 is excluded uniformly with 502/503/504.
						if resp.StatusCode != 429 && resp.StatusCode != 500 && resp.StatusCode != 502 && resp.StatusCode != 503 && resp.StatusCode != 504 {
							responses[resp.StatusCode]++
						}
						respMu.Unlock()
						resp.Body.Close()
					}
				}()
			}

			ready.Wait()
			close(release)
			wg.Wait()
		}
		return responses, probeErrors
	}

	// classify sums the status counts into state-change evidence buckets.
	// A race manifests as inconsistent enforcement for identical state-changing
	// requests: multiple 2xx acceptances alongside 4xx rejections. E.g. a coupon
	// code accepted 3 times (200) and rejected 17 times (400) when it should only
	// be accepted once. Mixed 2xx/3xx or 2xx/404 outcomes carry no state-change
	// evidence, and uniform outcomes (including all-success) are inconclusive here
	// because this module cannot inspect server-side state.
	classify := func(responses map[int]int) (successCount, rejectionCount int) {
		for status, count := range responses {
			if status >= 200 && status < 300 {
				successCount += count
				continue
			}
			if status >= 400 && status < 500 && status != http.StatusNotFound && status != http.StatusTooManyRequests {
				rejectionCount += count
			}
		}
		return
	}

	responses, probeErrors := fireVolley(numRequests)
	successCount, rejectionCount := classify(responses)

	m.Mu.Lock()
	defer m.Mu.Unlock()

	switch {
	case len(responses) == 0:
		// Every probe errored (or was cancelled before any response): report
		// the failure instead of letting an all-errored volley look clean.
		detail := "No race-condition probe produced a classifiable response; race condition could not be assessed."
		if probeErrors > 0 {
			detail = fmt.Sprintf("All %d race-condition probes failed with build/transport errors; race condition could not be assessed.", probeErrors)
		}
		m.results = append(m.results, RaceConditionTestingResult{
			Target: raceURL,
			Status: statusFromEvidence(EvidenceWeak, false),
			Detail: detail,
		})
	case successCount > 1 && rejectionCount > 0:
		// A single mixed 2xx/4xx volley is not sufficient race evidence: the
		// mix must reproduce on a second identical volley before it is
		// reported as a confirmed race condition.
		secondResponses, _ := fireVolley(numRequests)
		secondSuccess, secondRejection := classify(secondResponses)
		if secondSuccess > 1 && secondRejection > 0 {
			detail := fmt.Sprintf("Race condition: two consecutive concurrent volleys yielded inconsistent enforcement (first: %v, second: %v).", responses, secondResponses)
			m.results = append(m.results, RaceConditionTestingResult{
				Target: raceURL,
				Status: statusFromEvidence(EvidenceConfirmed, false),
				Detail: detail,
			})
		} else {
			detail := fmt.Sprintf("Mixed enforcement (%v) was not reproduced on a second volley (mix: %v); race condition unconfirmed.", responses, secondResponses)
			m.results = append(m.results, RaceConditionTestingResult{
				Target: raceURL,
				Status: statusFromEvidence(EvidenceWeak, false),
				Detail: detail,
			})
		}
	default:
		detail := fmt.Sprintf("No race-condition differential observed from concurrent requests (status mix: %v).", responses)
		if probeErrors > 0 {
			detail += fmt.Sprintf(" %d probe(s) failed with build/transport errors.", probeErrors)
		}
		m.results = append(m.results, RaceConditionTestingResult{
			Target: raceURL,
			Status: statusFromEvidence(EvidenceWeak, false),
			Detail: detail,
		})
	}
}

func init() {
	RegisterModule("race_condition_testing", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {

		target := PayloadString(payload, "url", PayloadString(payload, "target", ""))
		onLog(fmt.Sprintf("Starting RaceConditionTesting on: %s", target))

		tester := NewRaceConditionTesting(target)

		// The executor always injects payload["url"] from url/target/ip, so
		// the mere presence of a URL cannot distinguish an agent-supplied
		// single-use endpoint from a bare target: only an explicit request
		// shape (param, body, or a non-POST method) selects direct racing;
		// otherwise the module discovers state-changing candidates from the
		// crawl surface.
		if PayloadString(payload, "param", "") != "" || PayloadString(payload, "body", "") != "" ||
			strings.ToUpper(PayloadString(payload, "method", http.MethodPost)) != http.MethodPost {
			tester.Endpoint = target
		}
		tester.Method = strings.ToUpper(PayloadString(payload, "method", http.MethodPost))
		tester.Body = PayloadString(payload, "body", "")
		tester.Param = PayloadString(payload, "param", "")

		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}
