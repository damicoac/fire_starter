package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// GraphQLSecurityTestingResult holds one finding row of the
// graphql_security_testing module execution.
type GraphQLSecurityTestingResult struct {
	Target string `json:"target"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// GraphQLSecurityTesting probes GraphQL endpoints for enabled introspection
// (confirmed vulnerability) and for batching / alias-depth abuse potential
// (informational findings).
type GraphQLSecurityTesting struct {
	BaseModule
	Target  string
	results []GraphQLSecurityTestingResult
}

// NewGraphQLSecurityTesting creates a new instance of GraphQLSecurityTesting.
func NewGraphQLSecurityTesting(target string) *GraphQLSecurityTesting {
	return &GraphQLSecurityTesting{
		BaseModule: BaseModule{
			Client:     NewHTTPClient(10 * time.Second),
			MaxThreads: 1, // Don't want to actually DoS the target
		},
		Target: EnsureHTTPPrefix(target),
	}
}

func (m *GraphQLSecurityTesting) Execute(ctx context.Context) ([]GraphQLSecurityTestingResult, error) {
	m.results = make([]GraphQLSecurityTestingResult, 0)

	endpoints := []string{
		m.Target,
		strings.TrimRight(m.Target, "/") + "/graphql",
		strings.TrimRight(m.Target, "/") + "/api/graphql",
		strings.TrimRight(m.Target, "/") + "/v1/graphql",
	}

	query := map[string]string{
		"query": "\n    query IntrospectionQuery {\n      __schema {\n        queryType { name }\n        mutationType { name }\n        subscriptionType { name }\n        types { name }\n      }\n    }\n  ",
	}
	payload, _ := json.Marshal(query)

	probed := false

	// Introspection probe first: the first endpoint exposing a real schema
	// is a confirmed finding and ends the run.
	for _, endpoint := range endpoints {
		select {
		case <-ctx.Done():
			return m.results, ctx.Err()
		default:
			req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewBuffer(payload))
			if err != nil {
				continue
			}
			req.Header.Set("Content-Type", "application/json")

			resp, err := m.Client.Do(req)
			if err != nil {
				continue
			}
			bodyBytes, readErr := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
			resp.Body.Close()
			if readErr != nil {
				continue
			}
			probed = true

			if resp.StatusCode == http.StatusOK {
				var parsed struct {
					Data struct {
						Schema struct {
							Types []json.RawMessage `json:"types"`
						} `json:"__schema"`
					} `json:"data"`
				}
				// Require real introspection data: a hardened server echoing the
				// blocked field name in its error body must not count.
				if err := json.Unmarshal(bodyBytes, &parsed); err == nil && len(parsed.Data.Schema.Types) > 0 {
					m.Mu.Lock()
					m.RecordPoC(req, nil, "GraphQL Introspection enabled at "+endpoint)
					m.results = append(m.results, GraphQLSecurityTestingResult{
						Target: m.Target,
						Status: "vulnerable",
						Detail: "GraphQL Introspection enabled at " + endpoint,
					})
					m.Mu.Unlock()
					return m.results, nil // found one, can stop
				}
			}
		}
	}

	// Advanced technique probes: batching + alias batching / deep query,
	// deduped per host so mirror-path findings collapse to one row each.
	probes := 0
	seen := make(map[string]bool)
	for _, ep := range endpoints {
		select {
		case <-ctx.Done():
			return m.results, ctx.Err()
		default:
			probes += m.testBatching(ctx, ep, seen)
			probes += m.testAliases(ctx, ep, seen)
		}
	}

	if !probed && probes == 0 {
		m.results = append(m.results, GraphQLSecurityTestingResult{
			Target: m.Target,
			Status: "inconclusive",
			Detail: "No GraphQL endpoint produced a readable response; introspection and advanced technique status unknown.",
		})
	}

	return m.results, nil
}

// graphqlSecurityFindingKey builds the (host, finding-kind) dedupe key for a
// probe endpoint, so mirror-path findings on the same host collapse to one.
func graphqlSecurityFindingKey(endpoint, kind string) string {
	host := endpoint
	if u, err := url.Parse(endpoint); err == nil && u.Host != "" {
		host = u.Host
	}
	return host + "|" + kind
}

// graphqlRawMessageHasContent reports whether a raw JSON field carries a
// non-null value.
func graphqlRawMessageHasContent(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

// graphqlRawMessageIsEmptyArray reports whether a raw JSON field is an empty
// array ("[]"), which per the GraphQL spec is not an error outcome.
func graphqlRawMessageIsEmptyArray(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return bytes.Equal(trimmed, []byte("[]"))
}

func (m *GraphQLSecurityTesting) testBatching(ctx context.Context, endpoint string, seen map[string]bool) int {
	testURL := endpoint

	// Test array batching payload
	payload := `[{"query":"query{__typename}"},{"query":"query{__typename}"}]`

	req, err := http.NewRequestWithContext(ctx, "POST", testURL, bytes.NewBufferString(payload))
	if err != nil {
		return 0
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.Client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()

	bodyBytes, readErr := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if readErr != nil {
		return 0
	}

	// A batched response is a JSON array with >= 2 entries, each carrying
	// non-empty data that actually executed the batched query (a __typename
	// field per entry) and none carrying errors. Array-shaped JSON that is
	// not a real batch result must not count.
	if resp.StatusCode == http.StatusOK {
		var results []struct {
			Data   json.RawMessage `json:"data"`
			Errors json.RawMessage `json:"errors"`
		}
		if err := json.Unmarshal(bodyBytes, &results); err == nil && len(results) >= 2 {
			allData := true
			anyErrors := false
			for _, entry := range results {
				if !graphqlRawMessageHasContent(entry.Data) {
					allData = false
					continue
				}
				var dataObj map[string]any
				if err := json.Unmarshal(entry.Data, &dataObj); err != nil || dataObj == nil {
					allData = false
					continue
				}
				if _, ok := dataObj["__typename"]; !ok {
					allData = false
				}
				if graphqlRawMessageHasContent(entry.Errors) && !graphqlRawMessageIsEmptyArray(entry.Errors) {
					anyErrors = true
				}
			}
			if allData && !anyErrors {
				key := graphqlSecurityFindingKey(testURL, "batching")
				m.Mu.Lock()
				if !seen[key] {
					seen[key] = true
					m.RecordPoC(req, []byte(payload), fmt.Sprintf("GraphQL Query Batching Enabled at: %s", testURL))
					m.results = append(m.results, GraphQLSecurityTestingResult{
						Target: m.Target,
						// Query batching is a spec feature; its abuse potential is
						// configuration-dependent, so report it as informational.
						Status: "informational",
						Detail: fmt.Sprintf("GraphQL endpoint supports query batching (potential DoS/Brute Force): %s", testURL),
					})
				}
				m.Mu.Unlock()
			}
		}
	}
	return 1
}

func (m *GraphQLSecurityTesting) testAliases(ctx context.Context, endpoint string, seen map[string]bool) int {
	testURL := endpoint

	// Test alias batching / deep query using aliases
	payload := `{"query":"query{a1:__typename,a2:__typename,a3:__typename,a4:__typename,a5:__typename}"}`

	req, err := http.NewRequestWithContext(ctx, "POST", testURL, bytes.NewBufferString(payload))
	if err != nil {
		return 0
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.Client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()

	bodyBytes, readErr := ReadBoundedBody(resp.Body, MaxResponseBodyBytes)
	if readErr != nil {
		return 0
	}

	// Vulnerable only when the response data object actually carries all
	// five aliases with non-null values — validation errors echoing the
	// alias names must not count.
	if resp.StatusCode == http.StatusOK {
		var parsed struct {
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal(bodyBytes, &parsed); err == nil && len(parsed.Data) > 0 {
			allAliases := true
			for _, alias := range []string{"a1", "a2", "a3", "a4", "a5"} {
				if v, ok := parsed.Data[alias]; !ok || v == nil {
					allAliases = false
					break
				}
			}
			if allAliases {
				key := graphqlSecurityFindingKey(testURL, "aliases")
				m.Mu.Lock()
				if !seen[key] {
					seen[key] = true
					m.RecordPoC(req, []byte(payload), fmt.Sprintf("GraphQL Alias Batching / Deep Query Allowed at: %s", testURL))
					m.results = append(m.results, GraphQLSecurityTestingResult{
						Target: m.Target,
						// Serving multiple aliases is spec behavior; missing
						// complexity limits are a hardening gap, not a confirmed
						// vulnerability.
						Status: "informational",
						Detail: fmt.Sprintf("GraphQL endpoint does not restrict query complexity/aliases: %s", testURL),
					})
				}
				m.Mu.Unlock()
			}
		}
	}
	return 1
}

func init() {
	RegisterModule("graphql_security_testing", func(payload map[string]any, onLog func(string)) (ExecutableModule, error) {
		target := PayloadString(payload, "url", "")
		onLog(fmt.Sprintf("Starting GraphQLSecurityTesting on: %s", target))

		tester := NewGraphQLSecurityTesting(target)

		return ModuleWrapper{
			Module: tester,
			ExecuteFunc: func(ctx context.Context) (any, error) {
				return tester.Execute(ctx)
			},
		}, nil
	})
}
