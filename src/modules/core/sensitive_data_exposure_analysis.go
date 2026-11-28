package core

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// SensitiveDataExposureAnalysis crawls the target (authenticated when the
// session plumbing supplies a cookie), scans every crawled response body and
// any stored test-case result data passed in the payload for high-value
// secrets, and reports findings. Secret classes (cloud keys, private keys,
// JWTs, API-key assignments) are only confirmed when the module stores the
// full request/response evidence via RecordFullPoC; personal data such as
// email addresses stays informational.
type SensitiveDataExposureAnalysis struct {
	BaseModule
	TargetURL  string
	MaxDepth   int
	ExtraURLs  []string
	ResultData []string
}

// NewSensitiveDataExposureAnalysis creates the module with its shared HTTP client.
func NewSensitiveDataExposureAnalysis(targetURL string, maxDepth int, extraURLs []string, resultData []string) *SensitiveDataExposureAnalysis {
	if maxDepth <= 0 {
		maxDepth = 2
	}
	return &SensitiveDataExposureAnalysis{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		TargetURL:  EnsureHTTPPrefix(targetURL),
		MaxDepth:   maxDepth,
		ExtraURLs:  extraURLs,
		ResultData: resultData,
	}
}

var (
	awsAccessKeyPattern  = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	pemPrivateKeyPattern = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	jwtPattern           = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.`)
	apiKeyAssignPattern  = regexp.MustCompile(`(?i)api[_-]?key["']?\s*[:=]\s*["'][A-Za-z0-9_-]{16,}`)
	emailPattern         = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
)

// maxSensitiveScanPages bounds how many crawled pages are fetched and scanned.
const maxSensitiveScanPages = 50

// maxSensitiveFindings bounds the findings reported per run.
const maxSensitiveFindings = 20

// sensitiveResult is one entry of the module's result payload.
type sensitiveResult struct {
	URL        string `json:"url,omitempty"`
	Status     string `json:"status"`
	Finding    string `json:"finding,omitempty"`
	Detail     string `json:"detail,omitempty"`
	SecretType string `json:"secret_type,omitempty"`
	Evidence   string `json:"evidence,omitempty"`
}

// secretKind describes one secret class and its finding wording.
type secretKind struct {
	name    string
	pattern *regexp.Regexp
	label   string
}

var secretKinds = []secretKind{
	{"aws_access_key", awsAccessKeyPattern, "AWS access key exposed"},
	{"pem_private_key", pemPrivateKeyPattern, "PEM private-key block exposed"},
	{"jwt_token", jwtPattern, "JWT token exposed"},
	{"api_key_assignment", apiKeyAssignPattern, "API key assignment exposed"},
}

// previewSecret renders a bounded match preview for finding text: enough to
// defend the finding, short enough not to duplicate the full secret stored in
// the PoC response.
func previewSecret(match string) string {
	const keep = 8
	runes := []rune(match)
	if len(runes) <= keep {
		return match
	}
	return string(runes[:keep]) + "..."
}

func (s *SensitiveDataExposureAnalysis) Execute(ctx context.Context) ([]sensitiveResult, error) {
	if s.TargetURL == "" {
		return nil, fmt.Errorf("sensitive_data_exposure_analysis: target url is required")
	}

	crawler := NewWebCrawler(s.TargetURL, s.ExtraURLs, s.MaxDepth)
	crawler.MaxThreads = s.MaxThreads
	crawler.SetCookies(s.BaseModule.GetCookies())
	urls, err := crawler.Crawl(ctx)
	if err != nil {
		return []sensitiveResult{{
			Status: "inconclusive",
			Detail: fmt.Sprintf("crawl failed: %v", err),
		}}, nil
	}
	if len(s.ExtraURLs) == 0 {
		// Always include the entry page itself so a one-page site is scanned.
		urls = append([]string{s.TargetURL}, urls...)
	}
	seen := make(map[string]bool, len(urls))
	deduped := urls[:0]
	for _, u := range urls {
		if !seen[u] {
			seen[u] = true
			deduped = append(deduped, u)
		}
	}
	urls = deduped

	client := s.Client
	if client == nil {
		client = NewHTTPClient(10 * time.Second)
	}
	cookies := s.BaseModule.GetCookies()

	results := make([]sensitiveResult, 0)
	scanned := 0
	for _, pageURL := range urls {
		if scanned >= maxSensitiveScanPages || len(results) >= maxSensitiveFindings {
			break
		}
		scanned++

		body, statusCode, err := s.fetchPage(ctx, client, pageURL, cookies)
		if err != nil || body == "" {
			continue
		}

		for _, kind := range secretKinds {
			match := kind.pattern.FindString(body)
			if match == "" {
				continue
			}
			request := ""
			if req := s.buildGet(pageURL, cookies); req != nil {
				request = GenerateCurlCommand(req, nil)
			}
			s.RecordFullPoC(
				fmt.Sprintf("%s at %s", kind.label, pageURL),
				request,
				body,
				statusCode,
			)
			results = append(results, sensitiveResult{
				URL:        pageURL,
				Status:     "vulnerable",
				Finding:    fmt.Sprintf("%s at %s (match: %s)", kind.label, pageURL, previewSecret(match)),
				SecretType: kind.name,
				Evidence:   fmt.Sprintf("response body of GET %s (HTTP %d) contains %s", pageURL, statusCode, kind.name),
			})
			if len(results) >= maxSensitiveFindings {
				break
			}
		}

		// Personal data (email addresses) is informational only.
		emails := uniqueMatches(emailPattern, body)
		if len(emails) > 0 && len(results) < maxSensitiveFindings {
			shown := emails
			if len(shown) > 5 {
				shown = shown[:5]
			}
			results = append(results, sensitiveResult{
				URL:     pageURL,
				Status:  "informational",
				Finding: fmt.Sprintf("%d email address(es) exposed at %s", len(emails), pageURL),
				Detail:  "personal data exposure (informational): " + strings.Join(shown, ", "),
			})
		}
	}

	// Stored test-case result data can also carry secrets. Without the
	// original request/response in hand this module cannot confirm them, so
	// they surface as informational candidates for a verified re-test.
	for i, data := range s.ResultData {
		if data == "" || len(results) >= maxSensitiveFindings {
			break
		}
		for _, kind := range secretKinds {
			match := kind.pattern.FindString(data)
			if match == "" {
				continue
			}
			results = append(results, sensitiveResult{
				Status:     "informational",
				Finding:    fmt.Sprintf("%s pattern in stored test-case result #%d (unverified: re-test to confirm)", kind.label, i+1),
				SecretType: kind.name,
				Evidence:   previewSecret(match),
			})
			break
		}
	}

	return results, nil
}

func (s *SensitiveDataExposureAnalysis) fetchPage(ctx context.Context, client *http.Client, pageURL, cookies string) (string, int, error) {
	req := s.buildGet(pageURL, cookies)
	if req == nil {
		return "", 0, fmt.Errorf("invalid url %q", pageURL)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	bodyBytes, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		return "", 0, err
	}
	return string(bodyBytes), resp.StatusCode, nil
}

func (s *SensitiveDataExposureAnalysis) buildGet(pageURL, cookies string) *http.Request {
	req, err := http.NewRequest(http.MethodGet, pageURL, nil)
	if err != nil {
		return nil
	}
	if parsed, err := url.Parse(pageURL); err != nil || parsed.Host == "" {
		return nil
	}
	if cookies != "" {
		req.Header.Set("Cookie", cookies)
	}
	return req
}

func uniqueMatches(re *regexp.Regexp, body string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, m := range re.FindAllString(body, -1) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

func init() {
	RegisterModule("sensitive_data_exposure_analysis", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		target := PayloadString(payload, "url", "")
		if target == "" {
			target = PayloadString(payload, "target", "")
		}
		maxDepth := PayloadInt(payload, "max_depth", 2)

		var extraURLs []string
		if urlsAny, ok := payload["urls"].([]any); ok {
			for _, u := range urlsAny {
				if s, ok := u.(string); ok && s != "" {
					extraURLs = append(extraURLs, s)
				}
			}
		}

		var resultData []string
		switch rd := payload["result_data"].(type) {
		case string:
			if rd != "" {
				resultData = append(resultData, rd)
			}
		case []any:
			for _, item := range rd {
				if s, ok := item.(string); ok && s != "" {
					resultData = append(resultData, s)
				}
			}
		}

		onLog(fmt.Sprintf("Starting sensitive_data_exposure_analysis on: %s (depth %d, %d extra urls, %d stored results)", target, maxDepth, len(extraURLs), len(resultData)))

		module := NewSensitiveDataExposureAnalysis(target, maxDepth, extraURLs, resultData)

		return ModuleWrapper{
			Module: module,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return module.Execute(ctx)
			},
		}, nil
	})
}
