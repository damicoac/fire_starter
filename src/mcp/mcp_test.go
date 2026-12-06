package mcp_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"fire_starter/src/agent"
	"fire_starter/src/executor"
	"fire_starter/src/matrix"
	"fire_starter/src/mcp"
)

func TestDualMCPClientAndServer(t *testing.T) {
	serverReader, clientWriter := io.Pipe()
	clientReader, serverWriter := io.Pipe()

	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	kg.AddURL("http://example.com/login", "")

	decisions := []executor.Decision{
		{Identifier: "tool_test", Technique: "unknown_technique", UseCase: "testing"},
	}
	executor, _ := executor.New(decisions)

	server := mcp.NewMCPServer(kg, executor, nil)

	go func() {
		_ = server.ServeSTDIO(serverReader, serverWriter)
	}()

	client := NewMCPClient(clientReader, clientWriter)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// 1. Verify tools/list over JSON-RPC
	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("failed to list tools: %v", err)
	}

	if len(tools) < 7 {
		t.Fatalf("expected at least 7 tools registered on MCP server, got %d", len(tools))
	}

	toolMap := make(map[string]bool)
	for _, tDesc := range tools {
		toolMap[tDesc.Name] = true
	}

	expectedTools := []string{
		"fire_starter_query_kg",
		"fire_starter_get_sitemap",
		"fire_starter_get_vulnerabilities",
		"fire_starter_execute_module",
		"fire_starter_execute_tool",
		"fire_starter_list_modules",
		"fire_starter_list_tools",
		"fire_starter_get_target",
	}
	for _, exp := range expectedTools {
		if !toolMap[exp] {
			t.Errorf("expected tool %q to be registered", exp)
		}
	}

	// Execute/list builtin tools must advertise the registry's input schema
	// (argument shapes previously existed only in the registry).
	for _, name := range []string{"fire_starter_execute_module", "fire_starter_execute_tool", "fire_starter_list_modules", "fire_starter_list_tools"} {
		for _, tDesc := range tools {
			if tDesc.Name == name && len(tDesc.InputSchema) == 0 {
				t.Errorf("expected tool %q to advertise an input schema", name)
			}
		}
	}

	// 2. Verify fire_starter_query_kg over JSON-RPC
	resRaw, err := client.CallTool(ctx, "fire_starter_query_kg", nil)
	if err != nil {
		t.Fatalf("failed to call fire_starter_query_kg: %v", err)
	}

	var res map[string]interface{}
	if err := json.Unmarshal(resRaw, &res); err != nil {
		t.Fatalf("failed to unmarshal tool result: %v", err)
	}

	if _, exists := res["target_url_count"]; !exists {
		t.Errorf("expected 'target_url_count' field in Knowledge Graph query response")
	}

	// 3. Verify fire_starter_list_modules over JSON-RPC
	listResRaw, err := client.CallTool(ctx, "fire_starter_list_modules", nil)
	if err != nil {
		t.Fatalf("failed to call fire_starter_list_modules: %v", err)
	}
	var listRes map[string]interface{}
	if err := json.Unmarshal(listResRaw, &listRes); err != nil {
		t.Fatalf("failed to unmarshal list_modules result: %v", err)
	}
	if _, ok := listRes["modules"]; !ok {
		t.Errorf("expected 'modules' array in list_modules response")
	}

	// 4. Verify fire_starter_get_target over JSON-RPC (targets are host-keyed;
	// the /login URL lives in the host target's SiteMap)
	targetResRaw, err := client.CallTool(ctx, "fire_starter_get_target", map[string]interface{}{"target": "example.com"})
	if err != nil {
		t.Fatalf("failed to call fire_starter_get_target: %v", err)
	}
	var targetRes map[string]interface{}
	if err := json.Unmarshal(targetResRaw, &targetRes); err != nil {
		t.Fatalf("failed to unmarshal get_target result: %v", err)
	}
	if targetRes["status"] != "found" {
		t.Errorf("expected target status 'found', got %v", targetRes["status"])
	}
	if targetRes["value"] != "example.com" {
		t.Errorf("expected host-keyed target value 'example.com', got %v", targetRes["value"])
	}

	// 5. Verify fire_starter_get_sitemap over JSON-RPC
	sitemapResRaw, err := client.CallTool(ctx, "fire_starter_get_sitemap", map[string]interface{}{"target": "example.com"})
	if err != nil {
		t.Fatalf("failed to call fire_starter_get_sitemap: %v", err)
	}
	var sitemapRes map[string]interface{}
	if err := json.Unmarshal(sitemapResRaw, &sitemapRes); err != nil {
		t.Fatalf("failed to unmarshal get_sitemap result: %v", err)
	}
	if sitemapRes["status"] != "found" {
		t.Errorf("expected sitemap status 'found', got %v", sitemapRes["status"])
	}
	if nodeCount, ok := sitemapRes["node_count"].(float64); !ok || nodeCount < 1 {
		t.Errorf("expected discovered /login URL in the host target's sitemap, node_count = %v", sitemapRes["node_count"])
	}

	// 6. Verify fire_starter_get_vulnerabilities over JSON-RPC
	vulnsResRaw, err := client.CallTool(ctx, "fire_starter_get_vulnerabilities", nil)
	if err != nil {
		t.Fatalf("failed to call fire_starter_get_vulnerabilities: %v", err)
	}
	var vulnsRes map[string]interface{}
	if err := json.Unmarshal(vulnsResRaw, &vulnsRes); err != nil {
		t.Fatalf("failed to unmarshal get_vulnerabilities result: %v", err)
	}
	if _, ok := vulnsRes["vulnerabilities"]; !ok {
		t.Errorf("expected 'vulnerabilities' array in response")
	}

	// 6b. Verify fire_starter_get_vulnerabilities with target filter
	targetVulnsRaw, err := client.CallTool(ctx, "fire_starter_get_vulnerabilities", map[string]interface{}{"target": "example.com"})
	if err != nil {
		t.Fatalf("failed to call fire_starter_get_vulnerabilities with target: %v", err)
	}
	var targetVulnsRes map[string]interface{}
	if err := json.Unmarshal(targetVulnsRaw, &targetVulnsRes); err != nil {
		t.Fatalf("failed to unmarshal filtered vulns result: %v", err)
	}
	if _, ok := targetVulnsRes["vulnerabilities"]; !ok {
		t.Errorf("expected 'vulnerabilities' array in response")
	}
}

func TestMCPExecScopeGuard(t *testing.T) {
	serverReader, clientWriter := io.Pipe()
	clientReader, serverWriter := io.Pipe()

	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()

	decisions := []executor.Decision{
		{Identifier: "tool_scope", Technique: "unknown_technique", UseCase: "testing"},
	}
	executor, err := executor.New(decisions)
	if err != nil {
		t.Fatalf("failed to build executor: %v", err)
	}

	// Scope derived from an engagement config: only the configured target
	// (localhost) and its IPs are authorized.
	cfg := agent.Config{
		Target:      "localhost",
		IPWhitelist: []string{"127.0.0.1"},
	}
	server := mcp.NewMCPServer(kg, executor, agent.ConfigScopeGuard(cfg))

	go func() {
		_ = server.ServeSTDIO(serverReader, serverWriter)
	}()

	client := NewMCPClient(clientReader, clientWriter)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Execution against a non-whitelisted target must be rejected by the
	//    scope guard with a "target out of scope" JSON-RPC error.
	_, err = client.CallTool(ctx, "fire_starter_execute_module", map[string]interface{}{
		"module_name": "tool_scope",
		"payload":     map[string]interface{}{"url": "http://192.0.2.123/login"},
	})
	if err == nil {
		t.Fatal("expected JSON-RPC error for out-of-scope target, got nil")
	}
	if !strings.Contains(err.Error(), "target out of scope") {
		t.Fatalf("expected 'target out of scope' error, got %q", err.Error())
	}

	// 2. A payload with neither url nor ip passes the check-time guard: with
	//    no target-bearing value to inspect there is nothing to reject, and
	//    the connect-time dial guard (installed on the shared transport by
	//    ConfigureTransport in the MCP entrypoint) closes the egress gap.
	//    The module call itself may fail with its own (module-level) error —
	//    only the scope rejection matters here.
	_, err = client.CallTool(ctx, "fire_starter_execute_tool", map[string]interface{}{
		"module_name": "tool_scope",
		"payload":     map[string]interface{}{},
	})
	if err != nil && strings.Contains(err.Error(), "target out of scope") {
		t.Fatalf("empty payload was rejected by the check-time guard: %v", err)
	}

	// 2b. Bypass attempt: an in-scope url paired with an out-of-scope target
	//     key must still be rejected — the guard validates every host-ish
	//     key (url, ip, target), not just the first one present.
	_, err = client.CallTool(ctx, "fire_starter_execute_module", map[string]interface{}{
		"module_name": "tool_scope",
		"payload": map[string]interface{}{
			"url":    "http://127.0.0.1:59999/",
			"target": "http://198.51.100.7/",
		},
	})
	if err == nil || !strings.Contains(err.Error(), "target out of scope") {
		t.Fatalf("expected 'target out of scope' error for out-of-scope target key, got %v", err)
	}

	// 2c. Same bypass through the ip key.
	_, err = client.CallTool(ctx, "fire_starter_execute_tool", map[string]interface{}{
		"tool_name": "tool_scope",
		"payload": map[string]interface{}{
			"url": "http://127.0.0.1:59999/",
			"ip":  "198.51.100.7",
		},
	})
	if err == nil || !strings.Contains(err.Error(), "target out of scope") {
		t.Fatalf("expected 'target out of scope' error for out-of-scope ip key, got %v", err)
	}

	// 2d. Same bypass through a nested payload map (same key set the agent
	//     allowlist check covers).
	_, err = client.CallTool(ctx, "fire_starter_execute_module", map[string]interface{}{
		"module_name": "tool_scope",
		"payload": map[string]interface{}{
			"url": "http://127.0.0.1:59999/",
			"payload": map[string]interface{}{
				"target": "http://198.51.100.7/",
			},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "target out of scope") {
		t.Fatalf("expected 'target out of scope' error for out-of-scope nested payload, got %v", err)
	}

	// 2e. A payload that addresses the in-scope target through the target
	//     key alone passes the guard (no false positive on that key).
	_, err = client.CallTool(ctx, "fire_starter_execute_module", map[string]interface{}{
		"module_name": "tool_scope",
		"payload": map[string]interface{}{
			"target": "http://127.0.0.1:59999/",
		},
	})
	if err != nil && strings.Contains(err.Error(), "target out of scope") {
		t.Fatalf("in-scope target key was rejected by the scope guard: %v", err)
	}

	// 2f. Bypass attempt through the targets LIST (the key
	//     cross_target_credential_testing reads): an out-of-scope entry must
	//     be rejected even when other keys are in scope or absent.
	_, err = client.CallTool(ctx, "fire_starter_execute_module", map[string]interface{}{
		"module_name": "tool_scope",
		"payload": map[string]interface{}{
			"targets": []interface{}{"http://198.51.100.7/login"},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "target out of scope") {
		t.Fatalf("expected 'target out of scope' error for out-of-scope targets list, got %v", err)
	}

	// 2g. An in-scope targets list passes the guard.
	_, err = client.CallTool(ctx, "fire_starter_execute_module", map[string]interface{}{
		"module_name": "tool_scope",
		"payload": map[string]interface{}{
			"targets": []interface{}{"http://127.0.0.1:59999/", "http://127.0.0.1/"},
		},
	})
	if err != nil && strings.Contains(err.Error(), "target out of scope") {
		t.Fatalf("in-scope targets list was rejected by the scope guard: %v", err)
	}

	// 2h. A comma-separated bare string under a target-bearing key is split
	//     and each part checked.
	_, err = client.CallTool(ctx, "fire_starter_execute_tool", map[string]interface{}{
		"module_name": "tool_scope",
		"payload": map[string]interface{}{
			"domain": "127.0.0.1,198.51.100.7",
		},
	})
	if err == nil || !strings.Contains(err.Error(), "target out of scope") {
		t.Fatalf("expected 'target out of scope' error for comma-separated out-of-scope domain, got %v", err)
	}

	// 3. A whitelisted target passes the guard. The module call itself may
	//    fail with its own (module-level) error — only the guard is asserted
	//    here: the response must not be the scope rejection.
	_, err = client.CallTool(ctx, "fire_starter_execute_module", map[string]interface{}{
		"module_name": "tool_scope",
		"payload":     map[string]interface{}{"url": "http://127.0.0.1:59999/"},
	})
	if err != nil && strings.Contains(err.Error(), "target out of scope") {
		t.Fatalf("whitelisted target was rejected by the scope guard: %v", err)
	}
}

// TestMCPLoopbackDefaultGuard verifies the deny-by-default guard a server
// gets from NewMCPServer(nil): loopback targets pass the exec handler's scope
// check, public and unresolvable targets are rejected. Exercised through the
// JSON-RPC exec tools — the guard field is unexported.
func TestMCPLoopbackDefaultGuard(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	decisions := []executor.Decision{
		{Identifier: "tool_default", Technique: "unknown_technique", UseCase: "testing"},
	}
	executor, err := executor.New(decisions)
	if err != nil {
		t.Fatalf("failed to build executor: %v", err)
	}
	server := mcp.NewMCPServer(kg, executor, nil)

	cases := []struct {
		name    string
		payload map[string]interface{}
		inScope bool
	}{
		{"loopback ip literal", map[string]interface{}{"url": "http://127.0.0.1:8080/"}, true},
		{"localhost", map[string]interface{}{"url": "http://localhost/"}, true},
		{"public ip", map[string]interface{}{"url": "http://192.0.2.10/"}, false},
		{"empty hostname url", map[string]interface{}{"url": "http:///"}, false},
	}
	for _, tc := range cases {
		serverReader, clientWriter := io.Pipe()
		clientReader, serverWriter := io.Pipe()
		go func() {
			_ = server.ServeSTDIO(serverReader, serverWriter)
		}()
		client := NewMCPClient(clientReader, clientWriter)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := client.CallTool(ctx, "fire_starter_execute_module", map[string]interface{}{
			"module_name": "tool_default",
			"payload":     tc.payload,
		})
		cancel()
		scopeRejected := err != nil && strings.Contains(err.Error(), "target out of scope")
		if tc.inScope && scopeRejected {
			t.Errorf("%s: in-scope target rejected by default guard: %v", tc.name, err)
		}
		if !tc.inScope && !scopeRejected {
			t.Errorf("%s: out-of-scope target %v not rejected by default guard (err=%v)", tc.name, tc.payload, err)
		}
		_ = clientWriter.Close()
		_ = clientReader.Close()
		_ = serverReader.Close()
		_ = serverWriter.Close()
	}
}

func TestMCPClient_ConnectionClosed(t *testing.T) {
	serverReader, clientWriter := io.Pipe()
	clientReader, serverWriter := io.Pipe()

	client := NewMCPClient(clientReader, clientWriter)

	// Close the reader simulating abrupt server termination
	_ = serverReader.Close()
	_ = serverWriter.Close()
	_ = clientReader.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()

	_, err := client.CallMethod(ctx, "test_method", nil)
	if err == nil {
		t.Fatal("expected error on closed connection, got nil")
	}
}

// TestServeSTDIOStringIDRoundTrip verifies a JSON-RPC string request ID is
// echoed verbatim in the response instead of being coerced to a number.
func TestServeSTDIOStringIDRoundTrip(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	server := mcp.NewMCPServer(kg, nil, nil)

	input := `{"jsonrpc":"2.0","id":"abc","method":"tools/list"}` + "\n"
	var out bytes.Buffer
	if err := server.ServeSTDIO(strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeSTDIO returned error: %v", err)
	}

	var resp mcp.JSONRPCResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal response %q: %v", out.String(), err)
	}
	if string(resp.ID) != `"abc"` {
		t.Fatalf("expected verbatim string id \"abc\", got %s", resp.ID)
	}
}

// TestServeSTDIONotificationGetsNoResponse verifies a notification (request
// without an ID) produces no response bytes at all.
func TestServeSTDIONotificationGetsNoResponse(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	server := mcp.NewMCPServer(kg, nil, nil)

	input := `{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n" +
		`{"jsonrpc":"2.0","id":9,"method":"definitely_missing_method"}` + "\n"
	var out bytes.Buffer
	if err := server.ServeSTDIO(strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeSTDIO returned error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly one response line (the notification must go unanswered), got %d: %q", len(lines), out.String())
	}

	var resp mcp.JSONRPCResponse
	if err := json.Unmarshal([]byte(lines[0]), &resp); err != nil {
		t.Fatalf("failed to unmarshal response %q: %v", lines[0], err)
	}
	if string(resp.ID) != "9" {
		t.Fatalf("expected numeric id 9 echoed verbatim, got %s", resp.ID)
	}
	if resp.Error == nil || resp.Error.Code != -32601 {
		t.Fatalf("expected method-not-found error, got %+v", resp.Error)
	}
}

// TestServeSTDIOParseErrorEchoesRawID verifies a parse error response echoes
// the raw request ID when one is extractable from the malformed line, and
// omits the ID when it is not.
func TestServeSTDIOParseErrorEchoesRawID(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	server := mcp.NewMCPServer(kg, nil, nil)

	// A wrong-typed method makes the request unmarshal fail, but the id
	// field itself is intact and must be echoed verbatim.
	input := `{"jsonrpc":"2.0","id":"abc","method":123}` + "\n" +
		`{"jsonrpc":"2.0","method":"tools/list"` + "\n"
	var out bytes.Buffer
	if err := server.ServeSTDIO(strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeSTDIO returned error: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected exactly two parse-error responses, got %d: %q", len(lines), out.String())
	}

	var echoed mcp.JSONRPCResponse
	if err := json.Unmarshal([]byte(lines[0]), &echoed); err != nil {
		t.Fatalf("failed to unmarshal response %q: %v", lines[0], err)
	}
	if string(echoed.ID) != `"abc"` {
		t.Fatalf("expected parse error to echo raw string id \"abc\", got %s", echoed.ID)
	}
	if echoed.Error == nil || echoed.Error.Code != -32700 {
		t.Fatalf("expected parse error -32700, got %+v", echoed.Error)
	}

	var omitted mcp.JSONRPCResponse
	if err := json.Unmarshal([]byte(lines[1]), &omitted); err != nil {
		t.Fatalf("failed to unmarshal response %q: %v", lines[1], err)
	}
	if len(omitted.ID) != 0 {
		t.Fatalf("expected id omitted when not extractable, got %s", omitted.ID)
	}
	if omitted.Error == nil || omitted.Error.Code != -32700 {
		t.Fatalf("expected parse error -32700, got %+v", omitted.Error)
	}
}

// --- D3: initialize + request concurrency + EOF cancellation ---

// TestServeSTDIOInitializeHandshake verifies the minimal initialize method:
// a spec-following client gets protocolVersion "2024-11-05" and a tools
// capability, so it can complete the MCP handshake.
func TestServeSTDIOInitializeHandshake(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	server := mcp.NewMCPServer(kg, nil, nil)

	input := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n"
	var out bytes.Buffer
	if err := server.ServeSTDIO(strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeSTDIO returned error: %v", err)
	}

	var resp mcp.JSONRPCResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal response %q: %v", out.String(), err)
	}
	if resp.Error != nil {
		t.Fatalf("initialize returned error: %+v", resp.Error)
	}
	var result struct {
		ProtocolVersion string                 `json:"protocolVersion"`
		Capabilities    map[string]interface{} `json:"capabilities"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		t.Fatalf("failed to unmarshal result %q: %v", string(resp.Result), err)
	}
	if result.ProtocolVersion != "2024-11-05" {
		t.Fatalf("protocolVersion = %q, want 2024-11-05", result.ProtocolVersion)
	}
	if _, ok := result.Capabilities["tools"]; !ok {
		t.Fatalf("capabilities = %v, want tools capability present", result.Capabilities)
	}
}

// writeStdioRequest writes one JSON-RPC line to the server's stdin pipe.
func writeStdioRequest(t *testing.T, w *os.File, payload string) {
	t.Helper()
	if _, err := w.WriteString(payload + "\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
}

// waitToolEntered blocks until a tool handler signals entry, with a timeout
// so a regression to serial request handling fails instead of hanging.
func waitToolEntered(t *testing.T, ch chan string) string {
	t.Helper()
	select {
	case id := <-ch:
		return id
	case <-time.After(2 * time.Second):
		t.Fatalf("tool handler never entered (request not served concurrently?)")
		return ""
	}
}

// readStdioResponses reads exactly want response lines from the server's
// stdout pipe.
func readStdioResponses(t *testing.T, r *os.File, want int) []mcp.JSONRPCResponse {
	t.Helper()
	scanner := bufio.NewScanner(r)
	var responses []mcp.JSONRPCResponse
	for len(responses) < want && scanner.Scan() {
		var resp mcp.JSONRPCResponse
		if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
			t.Fatalf("failed to unmarshal response line %q: %v", scanner.Text(), err)
		}
		responses = append(responses, resp)
	}
	if len(responses) != want {
		t.Fatalf("read %d response lines, want %d", len(responses), want)
	}
	return responses
}

// TestServeSTDIOServesRequestsConcurrently pins per-request goroutines: two
// tools/call requests park in their handlers simultaneously (the second is
// read while the first is still blocked), release out of order, and both
// responses arrive — paired by ID, order not assumed.
func TestServeSTDIOServesRequestsConcurrently(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	server := mcp.NewMCPServer(kg, nil, nil)

	entered := make(chan string, 2)
	release := map[string]chan struct{}{
		"first":  make(chan struct{}),
		"second": make(chan struct{}),
	}
	server.RegisterTool(mcp.ToolDescriptor{Name: "blocking_tool", Description: "blocks until released"}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		id, _ := args["id"].(string)
		entered <- id
		<-release[id]
		return map[string]interface{}{"handled": id}, nil
	})

	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	defer inR.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	defer outR.Close()

	errCh := make(chan error, 1)
	go func() { errCh <- server.ServeSTDIO(inR, outW) }()

	writeStdioRequest(t, inW, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"blocking_tool","arguments":{"id":"first"}}}`)
	if got := waitToolEntered(t, entered); got != "first" {
		t.Fatalf("first handler entered = %q, want first", got)
	}
	writeStdioRequest(t, inW, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"blocking_tool","arguments":{"id":"second"}}}`)
	if got := waitToolEntered(t, entered); got != "second" {
		t.Fatalf("second handler entered = %q, want second (slow tools must not block the stdio loop)", got)
	}

	// Both handlers are parked; let the second complete before the first so
	// responses genuinely finish out of request order.
	close(release["second"])
	close(release["first"])

	responses := readStdioResponses(t, outR, 2)
	byID := make(map[string]string)
	for _, resp := range responses {
		if resp.Error != nil {
			t.Fatalf("response id %s returned error: %+v", string(resp.ID), resp.Error)
		}
		byID[string(resp.ID)] = string(resp.Result)
	}
	if _, ok := byID["1"]; !ok {
		t.Fatalf("responses = %v, want one paired to id 1", byID)
	}
	if _, ok := byID["2"]; !ok {
		t.Fatalf("responses = %v, want one paired to id 2", byID)
	}

	// Clean EOF: ServeSTDIO drains the in-flight writers and returns nil.
	if err := inW.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}
	select {
	case serveErr := <-errCh:
		if serveErr != nil {
			t.Fatalf("ServeSTDIO = %v, want nil after clean EOF", serveErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ServeSTDIO did not return after stdin EOF")
	}
}

// TestServeSTDIOCancelInFlightOnEOF pins EOF cancellation: closing stdin
// while a ctx-aware tool call is in flight cancels the handler's derived
// context, the handler finishes, and ServeSTDIO returns promptly instead of
// hanging on the abandoned request.
func TestServeSTDIOCancelInFlightOnEOF(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	server := mcp.NewMCPServer(kg, nil, nil)

	server.RegisterTool(mcp.ToolDescriptor{Name: "slow_tool", Description: "waits for ctx"}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})

	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	defer inR.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	defer outR.Close()

	errCh := make(chan error, 1)
	go func() { errCh <- server.ServeSTDIO(inR, outW) }()

	writeStdioRequest(t, inW, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"slow_tool","arguments":{}}}`)
	time.Sleep(50 * time.Millisecond) // let the request goroutine park on ctx.Done()

	start := time.Now()
	if err := inW.Close(); err != nil {
		t.Fatalf("close stdin: %v", err)
	}
	var serveErr error
	select {
	case serveErr = <-errCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("ServeSTDIO did not return within 2s of stdin EOF (in-flight request leaked)")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("ServeSTDIO took %v after EOF, want prompt return", elapsed)
	}
	if serveErr != nil {
		t.Fatalf("ServeSTDIO err = %v, want nil for clean EOF", serveErr)
	}

	// The cancelled handler still got a (error) response on the wire.
	responses := readStdioResponses(t, outR, 1)
	if string(responses[0].ID) != "7" {
		t.Fatalf("response id = %s, want 7", string(responses[0].ID))
	}
	if responses[0].Error == nil || !strings.Contains(responses[0].Error.Message, "context canceled") {
		t.Fatalf("response error = %+v, want the handler's context-canceled error", responses[0].Error)
	}
}

// --- D4: panic containment (MCP tools/call path) ---

// TestServeSTDIOPanickingToolReturnsJSONRPCError pins the recover wrapper
// around tool dispatch: a panicking handler surfaces as a -32000 JSON-RPC
// error whose message contains "tool panicked", and the server keeps
// serving on the same process.
func TestServeSTDIOPanickingToolReturnsJSONRPCError(t *testing.T) {
	kg := matrix.NewKnowledgeGraph()
	defer kg.Close()
	server := mcp.NewMCPServer(kg, nil, nil) // fresh per-server tool map

	server.RegisterTool(mcp.ToolDescriptor{Name: "boom_tool", Description: "always panics"}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		panic("module exploded")
	})

	input := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"boom_tool","arguments":{}}}` + "\n"
	var out bytes.Buffer
	if err := server.ServeSTDIO(strings.NewReader(input), &out); err != nil {
		t.Fatalf("ServeSTDIO returned error: %v", err)
	}

	var resp mcp.JSONRPCResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("failed to unmarshal response %q: %v", out.String(), err)
	}
	if resp.Error == nil || resp.Error.Code != -32000 {
		t.Fatalf("expected -32000 error response, got %+v", resp.Error)
	}
	if !strings.Contains(resp.Error.Message, "tool panicked") {
		t.Fatalf("error message = %q, want it to contain \"tool panicked\"", resp.Error.Message)
	}
}
