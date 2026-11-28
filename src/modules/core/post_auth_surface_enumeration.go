package core

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// PostAuthSurfaceEnumeration crawls the target twice through the shared
// WebCrawler loop — once without credentials and once with the session cookie
// injected by the session plumbing — and reports the endpoints that only the
// authenticated crawl can reach. Each newly-reachable endpoint is logged as an
// informational finding naming the endpoint and the required role, and is
// tagged as a candidate for BOLA/BFLA follow-up.
type PostAuthSurfaceEnumeration struct {
	BaseModule
	TargetURL string
	MaxDepth  int
}

// NewPostAuthSurfaceEnumeration creates the module with its shared HTTP client.
func NewPostAuthSurfaceEnumeration(targetURL string, maxDepth int) *PostAuthSurfaceEnumeration {
	if maxDepth <= 0 {
		maxDepth = 2
	}
	return &PostAuthSurfaceEnumeration{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 5,
		},
		TargetURL: EnsureHTTPPrefix(targetURL),
		MaxDepth:  maxDepth,
	}
}

// maxPostAuthFindings bounds how many newly-reachable endpoints are reported
// per run so a wide authenticated surface cannot flood the knowledge graph.
const maxPostAuthFindings = 25

// postAuthResult is one entry of the module's result payload.
type postAuthResult struct {
	URL                string   `json:"url,omitempty"`
	Status             string   `json:"status"`
	Finding            string   `json:"finding,omitempty"`
	Detail             string   `json:"detail,omitempty"`
	Endpoint           string   `json:"endpoint,omitempty"`
	RequiredRole       string   `json:"required_role,omitempty"`
	FollowUpCandidates []string `json:"follow_up_candidates,omitempty"`
}

func (p *PostAuthSurfaceEnumeration) Execute(ctx context.Context) ([]postAuthResult, error) {
	if p.TargetURL == "" {
		return nil, fmt.Errorf("post_auth_surface_enumeration: target url is required")
	}

	// Baseline: the unauthenticated site map. Run first so a server outage
	// surfaces here instead of manufacturing a full-auth diff.
	unauthCrawler := NewWebCrawler(p.TargetURL, nil, p.MaxDepth)
	unauthCrawler.MaxThreads = p.MaxThreads
	unauthURLs, err := unauthCrawler.Crawl(ctx)
	if err != nil {
		return []postAuthResult{{
			Status: "inconclusive",
			Detail: fmt.Sprintf("unauthenticated baseline crawl failed: %v", err),
		}}, nil
	}
	unauthSet := make(map[string]bool, len(unauthURLs))
	for _, u := range unauthURLs {
		unauthSet[u] = true
	}

	cookies := p.BaseModule.GetCookies()
	if strings.TrimSpace(cookies) == "" {
		return []postAuthResult{{
			Status: "inconclusive",
			Detail: "no session cookie supplied; run the module in an authenticated session to diff the authenticated surface",
		}}, nil
	}

	authCrawler := NewWebCrawler(p.TargetURL, nil, p.MaxDepth)
	authCrawler.MaxThreads = p.MaxThreads
	authCrawler.SetCookies(cookies)
	authURLs, err := authCrawler.Crawl(ctx)
	if err != nil {
		return []postAuthResult{{
			Status: "inconclusive",
			Detail: fmt.Sprintf("authenticated crawl failed: %v", err),
		}}, nil
	}

	results := make([]postAuthResult, 0)
	for _, u := range authURLs {
		if unauthSet[u] || len(results) >= maxPostAuthFindings {
			continue
		}
		finding := p.verifyEndpoint(ctx, u, cookies)
		if finding != nil {
			results = append(results, *finding)
		}
	}
	return results, nil
}

// verifyEndpoint re-fetches a newly-reachable URL with the session cookie,
// records a full PoC for the authenticated request, and renders the
// informational finding for the endpoint.
func (p *PostAuthSurfaceEnumeration) verifyEndpoint(ctx context.Context, endpoint, cookies string) *postAuthResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	if cookies != "" {
		req.Header.Set("Cookie", cookies)
	}

	client := p.Client
	if client == nil {
		client = NewHTTPClient(10 * time.Second)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	bodyBytes, err := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if err != nil {
		return nil
	}

	request := GenerateCurlCommand(req, nil)
	p.RecordFullPoC(
		fmt.Sprintf("authenticated-only endpoint reachable: %s", endpoint),
		request,
		string(bodyBytes),
		resp.StatusCode,
	)

	return &postAuthResult{
		URL:                endpoint,
		Status:             "informational",
		Finding:            fmt.Sprintf("authenticated-only endpoint reachable: %s", endpoint),
		Endpoint:           endpoint,
		RequiredRole:       "authenticated session",
		Detail:             fmt.Sprintf("endpoint returned HTTP %d with the session cookie but was unreachable unauthenticated; candidate for BOLA/BFLA follow-up", resp.StatusCode),
		FollowUpCandidates: []string{"broken_object_level_authorization_bola", "broken_function_level_authorization_bfla"},
	}
}

func init() {
	RegisterModule("post_auth_surface_enumeration", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		target := PayloadString(payload, "url", "")
		if target == "" {
			target = PayloadString(payload, "target", "")
		}
		maxDepth := PayloadInt(payload, "max_depth", 2)

		onLog(fmt.Sprintf("Starting post_auth_surface_enumeration on: %s (depth %d)", target, maxDepth))

		module := NewPostAuthSurfaceEnumeration(target, maxDepth)

		return ModuleWrapper{
			Module: module,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return module.Execute(ctx)
			},
		}, nil
	})
}
