package core

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// SubdomainAnalysis merges the former subdomain enumeration and subdomain
// takeover analysis techniques into a single pass over
// getDefaultWordlist().
//
// DNS query budget: each wordlist label gets exactly one A lookup, plus one
// CNAME lookup only when the A lookup did not definitively answer NXDOMAIN.
// An NXDOMAIN answer is name-level: no record of any type (including CNAME)
// can exist, and the takeover HTTP probe could not resolve the host anyway,
// so skipping the CNAME lookup there loses nothing observable while halving
// the ~280 queries the two former modules issued when both ran (~141 A
// lookups + ~140 CNAME lookups over the ~140-label wordlist). Labels whose A
// lookup fails transiently still get their CNAME lookup so takeover probing
// keeps the old takeover semantics under flaky DNS.
//
// Row kinds produced:
//   - "informational" — a label resolved (enumeration) or its CNAME matches a
//     takeover provider signature without a confirming error page
//     (takeover-suspect);
//   - "vulnerable"    — a label's CNAME points at a takeover provider and the
//     provider error marker was served (takeover-confirmed);
//   - "inconclusive"  — wildcard control, control-probe failure, or
//     wordlist-level summary rows.
//
// The former takeover "No subdomain could be resolved (N DNS lookups failed);
// takeover status unknown." summary is subsumed by the enumeration summary
// rows: both fire under exactly the same condition (nothing resolved) and
// share the same "inconclusive" status, so emitting both would duplicate rows.
type SubdomainAnalysisResult struct {
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// SubdomainAnalysis executes the subdomain_analysis security technique.
type SubdomainAnalysis struct {
	BaseModule
	Target      string
	results     []SubdomainAnalysisResult
	resolve     func(host string) ([]string, error)
	lookupCNAME func(ctx context.Context, host string) (string, error)
	wordlist    []string
}

func defaultLookupCNAME(ctx context.Context, host string) (string, error) {
	return net.DefaultResolver.LookupCNAME(ctx, host)
}

// NewSubdomainAnalysis creates a new instance of SubdomainAnalysis.
func NewSubdomainAnalysis(target string) *SubdomainAnalysis {
	// Strip scheme, path and port: DNS lookups need a bare hostname.
	target = ExtractTargetHost(target)
	return &SubdomainAnalysis{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		Target:      target,
		lookupCNAME: defaultLookupCNAME,
		wordlist:    getDefaultWordlist(),
	}
}

// SetResolver injects a custom DNS resolution function (used by tests).
func (m *SubdomainAnalysis) SetResolver(fn func(host string) ([]string, error)) {
	m.resolve = fn
}

// SetLookupCNAME injects a custom CNAME lookup function (used by tests).
func (m *SubdomainAnalysis) SetLookupCNAME(fn func(ctx context.Context, host string) (string, error)) {
	m.lookupCNAME = fn
}

// SetWordlist injects a custom wordlist (used by tests).
func (m *SubdomainAnalysis) SetWordlist(words []string) {
	m.wordlist = words
}

func (m *SubdomainAnalysis) Execute(ctx context.Context) ([]SubdomainAnalysisResult, error) {
	m.results = make([]SubdomainAnalysisResult, 0)

	if m.Target == "" {
		m.addResult("No resolvable target hostname after normalization", statusFromEvidence(EvidenceWeak, false))
		return m.results, nil
	}

	wordlist := m.wordlist
	if len(wordlist) == 0 {
		wordlist = getDefaultWordlist()
	}
	resolve := m.resolve
	if resolve == nil {
		resolve = net.LookupHost
	}

	// Wildcard-DNS control probe: a random label under the target should
	// never resolve. If it does, every wordlist candidate resolves too and
	// results are filtered against the wildcard IP set. The control probe goes
	// through lookupWithRetry so a single transient failure cannot empty the
	// wildcard set and mass-flag the whole wordlist.
	wildcardIPs := make(map[string]bool)
	if controlLabel := randomHexLabel(); controlLabel != "" {
		controlHost := fmt.Sprintf("%s.%s", controlLabel, m.Target)
		ips, err := lookupWithRetry(ctx, controlHost, resolve)
		switch {
		case err == nil && len(ips) > 0:
			for _, ip := range ips {
				wildcardIPs[ip] = true
			}
			m.addResult(fmt.Sprintf("Wildcard DNS detected: control host %s resolves; candidate results are filtered against the wildcard IP set", controlHost), statusFromEvidence(EvidenceWeak, false))
		case isNXDOMAIN(err):
			// Expected: the control host does not exist, so candidate
			// resolutions are meaningful.
		default:
			// The control probe failed even after retries: wildcard filtering
			// cannot be established, so judging candidates risks mass-flagging
			// the whole wordlist. Report one inconclusive row and skip judging.
			reason := "no addresses returned"
			if err != nil {
				reason = err.Error()
			}
			m.addResult(fmt.Sprintf("Wildcard DNS control probe failed (%s); candidate judging skipped because wildcard filtering cannot be established", reason), statusFromEvidence(EvidenceWeak, false))
			return m.results, ctx.Err()
		}
	}

	jobs := make(chan string, len(wordlist))
	for _, sub := range wordlist {
		jobs <- fmt.Sprintf("%s.%s", sub, m.Target)
	}
	close(jobs)

	var (
		wg            sync.WaitGroup
		countMu       sync.Mutex
		resolvedCount int
		otherErrCount int
	)

	for range m.MaxThreads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}

				ips, err := lookupWithRetry(ctx, job, resolve)

				countMu.Lock()
				takeover := false
				switch {
				case err == nil && len(ips) > 0:
					if !allInWildcard(ips, wildcardIPs) {
						// Wildcard answer: not a real subdomain, and takeover
						// probing a name the zone resolves for everyone is
						// meaningless.
						resolvedCount++
						takeover = true
					}
				case isNXDOMAIN(err):
					// Definitive negative: the name itself does not exist, so
					// no CNAME record can exist either and the takeover HTTP
					// probe could not resolve the host — skip the CNAME
					// lookup (see the type doc for the query-budget rationale).
				case err != nil:
					otherErrCount++
					// Transient A-lookup failure: the name may still carry a
					// CNAME takeover candidate, so keep probing (old takeover
					// semantics under flaky DNS).
					takeover = true
				}
				countMu.Unlock()

				if !takeover {
					continue
				}
				if err == nil && len(ips) > 0 {
					// A name resolving is an inventory fact, not a
					// vulnerability: report it as informational.
					m.addResult(fmt.Sprintf("Subdomain %s resolves to %s", job, strings.Join(ips, ", ")), "informational")
				}
				// The CNAME lookup and any takeover HTTP probes run outside
				// countMu: they are slow network operations and must not
				// serialize every worker (addResult and checkTakeover take
				// m.Mu internally).
				m.checkTakeover(ctx, job)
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
	}

	sort.Slice(m.results, func(i, j int) bool {
		return m.results[i].Detail < m.results[j].Detail
	})

	// Only summarize when the run completed: a cancelled scan must not be
	// reported as a clean or failed one.
	if ctx.Err() == nil {
		if resolvedCount == 0 && otherErrCount > 0 {
			m.addResult(fmt.Sprintf("DNS resolution failed for %d of %d candidates (non-NXDOMAIN errors); results unreliable", otherErrCount, len(wordlist)), statusFromEvidence(EvidenceWeak, false))
		} else if resolvedCount == 0 {
			// A ~140-name wordlist cannot confirm the absence of subdomains.
			m.addResult("No subdomains resolved from the wordlist; a wordlist scan cannot confirm absence of subdomains", statusFromEvidence(EvidenceWeak, false))
		}
	}

	return m.results, ctx.Err()
}

// lookupWithRetry retries transient DNS failures; NXDOMAIN is definitive and
// never retried.
func lookupWithRetry(ctx context.Context, host string, resolve func(string) ([]string, error)) ([]string, error) {
	maxRetries := 3
	baseDelay := 100 * time.Millisecond
	var ips []string
	var err error
	for attempt := range maxRetries {
		ips, err = resolve(host)
		if err == nil || isNXDOMAIN(err) || ctx.Err() != nil {
			return ips, err
		}
		time.Sleep(baseDelay * time.Duration(1<<attempt))
	}
	return ips, err
}

func isNXDOMAIN(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func allInWildcard(ips []string, wildcardIPs map[string]bool) bool {
	if len(wildcardIPs) == 0 {
		return false
	}
	for _, ip := range ips {
		if !wildcardIPs[ip] {
			return false
		}
	}
	return true
}

func randomHexLabel() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	return fmt.Sprintf("%x", b)
}

func (m *SubdomainAnalysis) addResult(detail, status string) {
	m.Mu.Lock()
	defer m.Mu.Unlock()
	m.results = append(m.results, SubdomainAnalysisResult{
		Target: m.Target,
		Status: status,
		Detail: detail,
	})
}

var takeoverSignatures = map[string]string{
	"s3.amazonaws.com":  "NoSuchBucket",
	"github.io":         "There isn't a GitHub Pages site here",
	"herokuapp.com":     "No such app",
	"zendesk.com":       "Help Center Closed",
	"azurewebsites.net": "404 Web Site not found",
}

// checkTakeover performs the takeover half of the analysis for one label: a
// single CNAME lookup, and only when the CNAME matches a provider signature
// an HTTP fetch with the provider-marker check.
func (m *SubdomainAnalysis) checkTakeover(ctx context.Context, sub string) {
	lookup := m.lookupCNAME
	if lookup == nil {
		lookup = defaultLookupCNAME
	}
	cname, err := lookup(ctx, sub)
	if err != nil {
		return
	}

	matched := false
	for cnameSig, errorSig := range takeoverSignatures {
		if strings.Contains(cname, cnameSig) {
			matched = true
			// Actually fetch the page to see if it's available for takeover.
			// Try HTTPS first (GitHub Pages/Heroku are HTTPS-only); fall back
			// to HTTP only when the HTTPS fetch itself failed.
			if fetched, confirmed := m.probeTakeover(ctx, sub, "https", cname, errorSig); fetched {
				if confirmed {
					return
				}
				continue
			}
			if _, confirmed := m.probeTakeover(ctx, sub, "http", cname, errorSig); confirmed {
				return
			}
		}
	}
	if matched {
		// Takeover-suspect: the CNAME points at a takeover-able provider but
		// no provider error marker was served over either scheme.
		m.addResult(fmt.Sprintf("Subdomain %s has a takeover-suspect CNAME (%s) but no provider error marker was served over HTTPS or HTTP", sub, cname), "informational")
	}
}

// probeTakeover fetches the subdomain over the given scheme and reports
// whether the fetch succeeded and whether the provider error marker was
// served (takeover confirmed).
func (m *SubdomainAnalysis) probeTakeover(ctx context.Context, sub, scheme, cname, errorSig string) (fetched, confirmed bool) {
	req, err := http.NewRequestWithContext(ctx, "GET", scheme+"://"+sub, nil)
	if err != nil {
		return false, false
	}
	resp, err := m.Client.Do(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()

	bodyBytes, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		// An unreadable body proves nothing; report "not verified" so the
		// http:// fallback scheme still runs.
		return false, false
	}

	if strings.Contains(string(bodyBytes), errorSig) {
		m.Mu.Lock()
		m.RecordPoC(req, nil, "Subdomain "+sub+" is vulnerable to takeover via "+cname)
		m.results = append(m.results, SubdomainAnalysisResult{
			Target: m.Target,
			Status: "vulnerable",
			Detail: "Subdomain " + sub + " is vulnerable to takeover via " + cname,
		})
		m.Mu.Unlock()
		return true, true
	}
	return true, false
}

func init() {
	RegisterModule("subdomain_analysis", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {

		target := PayloadString(payload, "url", "")
		if target == "" {
			target = PayloadString(payload, "target", "")
		}
		onLog(fmt.Sprintf("Starting SubdomainAnalysis on: %s", target))

		tester := NewSubdomainAnalysis(target)

		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}

// getDefaultWordlist returns a common subdomain wordlist for brute-force enumeration
func getDefaultWordlist() []string {
	return []string{
		"www", "mail", "ftp", "api", "admin", "dev", "staging",
		"test", "prod", "stage", "qa", "sandbox", "demo",
		"app", "web", "smtp", "pop3", "imap", "dns",
		"ns1", "ns2", "mx", "ns", "cdn", "static",
		"assets", "media", "img", "images", "files",
		"blog", "shop", "store", "docs", "help",
		"support", "portal", "dashboard", "login", "auth",
		"api-v1", "api-v2", "v1", "v2", "graphql",
		"git", "svn", "hg", "cvs", "ci", "cd",
		"jenkins", "travis", "circleci", "github",
		"status", "health", "metrics", "monitoring",
		"prometheus", "grafana", "elk", "kibana",
		"elastic", "logs", "logging",
		"internal", "private", "secure", "vault",
		"keyserver", "ldap", "radius", "acs",
		"sso", "oauth", "oidc",
		"auth0", "okta", "azuread", "identity",
		"cdn1", "cdn2", "edge", "origin",
		"backup", "archive", "old", "legacy",
		"deprecated", "temp",
		"mobile", "ios", "android", "webapp",
		"m", "m2", "mobile-api", "api-mobile",
		"dev1", "dev2", "staging1", "staging2",
		"uat", "preprod", "production", "prod1", "prod2",
		"db", "database", "mysql", "postgres", "mongo",
		"redis", "memcached", "cache", "elasticsearch",
		"search", "index", "crawler", "bot",
		"webmail", "cpanel", "whm",
		"ftp1", "ftp2", "ftptest", "sftp-test",
		"smtp-relay", "mail-relay", "mx1", "mx2",
		"webdav", "dav",
		"zookeeper", "kafka", "rabbitmq",
		"jira", "confluence", "wiki", "redmine",
		"gitlab", "gerrit",
		"cloudfront", "aws", "azure",
		"gcp", "office365", "sharepoint",
		"teams", "zendesk", "salesforce", "hubspot",
	}
}
