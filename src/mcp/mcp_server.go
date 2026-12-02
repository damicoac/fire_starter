package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"

	"fire_starter/src/agent"
	"fire_starter/src/matrix"

	"github.com/charmbracelet/log"
)

type ToolHandler func(ctx context.Context, args map[string]interface{}) (interface{}, error)

type RegisteredTool struct {
	Descriptor ToolDescriptor
	Handler    ToolHandler
}

type MCPServer struct {
	kg       *matrix.KnowledgeGraph
	executor *matrix.RealExecutor
	tools    map[string]RegisteredTool
	// allow decides whether a requested execution target is inside the
	// configured engagement scope. It is consulted before every module
	// execution and must never be nil in practice (NewMCPServer falls back
	// to defaultScopeAllow).
	allow func(target string) bool
}

// defaultScopeAllow is the deny-by-default guard used when no explicit scope
// function is supplied: only targets that resolve exclusively to loopback
// addresses (127.0.0.0/8, ::1) pass. An MCP server started without an
// engagement config must not enable technique execution against arbitrary
// remote hosts.
func DefaultScopeAllow(target string) bool {
	candidate := strings.TrimSpace(target)
	if candidate == "" {
		return false
	}
	if strings.Contains(candidate, "://") {
		u, err := url.Parse(candidate)
		if err != nil || u.Hostname() == "" {
			return false
		}
		candidate = u.Hostname()
	}
	if ip := net.ParseIP(candidate); ip != nil {
		return ip.IsLoopback()
	}
	ips, err := net.LookupIP(candidate)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !ip.IsLoopback() {
			return false
		}
	}
	return true
}

// NewMCPServer builds an MCP server. allow is the scope guard consulted by the
// module-execution tools; passing nil selects defaultScopeAllow (loopback
// only, deny everything else).
func NewMCPServer(kg *matrix.KnowledgeGraph, executor *matrix.RealExecutor, allow func(target string) bool) *MCPServer {
	if allow == nil {
		allow = DefaultScopeAllow
	}
	server := &MCPServer{
		kg:       kg,
		executor: executor,
		tools:    make(map[string]RegisteredTool),
		allow:    allow,
	}
	server.registerBuiltinTools()
	return server
}

func (s *MCPServer) RegisterTool(desc ToolDescriptor, handler ToolHandler) {
	s.tools[desc.Name] = RegisteredTool{
		Descriptor: desc,
		Handler:    handler,
	}
}

func (s *MCPServer) registerBuiltinTools() {
	// Every registry tool advertises the same argument shape (ip, url,
	// session_id, payload) — the exact keys the execute handler consumes — so
	// the execute/list builtin tools reuse it as their input schema and
	// tools/list advertises argument shapes that otherwise exist only in the
	// registry.
	execInputSchema := map[string]interface{}{}
	if s.executor != nil {
		if tools := s.executor.Tools(); len(tools) > 0 && tools[0].InputSchema != nil {
			execInputSchema = tools[0].InputSchema
		}
	}

	// 1. fire_starter_query_kg
	s.RegisterTool(ToolDescriptor{
		Name:        "fire_starter_query_kg",
		Description: "Query Fire Starter Knowledge Graph entities, tokens, credentials, and summary metrics",
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		if s.kg == nil {
			return map[string]interface{}{"status": "empty"}, nil
		}
		snap := s.kg.Snapshot()
		return map[string]interface{}{
			"target_url_count": snap.DiscoveredURLCount,
			"target_ip_count":  snap.DiscoveredIPCount,
			"open_ports":       snap.OpenPorts,
			"token_count":      snap.HarvestedTokenCount,
			"vuln_count":       snap.VulnerabilityCount,
			"targets":          s.kg.GetTargetValues(),
			"credentials":      s.kg.GetCredentials(),
		}, nil
	})

	// 2. fire_starter_get_sitemap
	s.RegisterTool(ToolDescriptor{
		Name:        "fire_starter_get_sitemap",
		Description: "Fetch the hierarchical attack surface SiteMap tree for a target",
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		if s.kg == nil {
			return nil, fmt.Errorf("knowledge graph not configured")
		}
		targetValue, _ := args["target"].(string)
		if targetValue == "" {
			return nil, fmt.Errorf("target argument is required")
		}
		target, ok := s.kg.GetTarget(targetValue)
		if !ok || target.SiteMap == nil {
			return map[string]interface{}{"status": "not_found"}, nil
		}
		return map[string]interface{}{
			"status":     "found",
			"target":     target.Value,
			"node_count": target.SiteMap.NodeCount(),
			"site_map":   target.SiteMap.Clone(),
		}, nil
	})

	// 3. fire_starter_get_vulnerabilities
	s.RegisterTool(ToolDescriptor{
		Name:        "fire_starter_get_vulnerabilities",
		Description: "Query confirmed and informational vulnerability findings from assessment records",
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		targetFilter, _ := args["target"].(string)
		if targetFilter != "" {
			vulns, err := matrix.GetVulnerabilitiesByTarget(targetFilter)
			if err != nil {
				// Only a not-yet-initialized database falls back to target
				// vulnerabilities from Knowledge Graph; a real DB error
				// (corrupt, locked, I/O) must surface, not yield
				// candidate-shaped or empty output.
				if !errors.Is(err, matrix.ErrDBNotInitialized) {
					log.Warnf("vulnerability query for target %q failed: %v", targetFilter, err)
					return nil, err
				}
				if s.kg != nil {
					var kgVulns []string
					if t, ok := s.kg.GetTarget(targetFilter); ok {
						kgVulns = append(kgVulns, t.Vulnerabilities...)
					}
					return map[string]interface{}{"vulnerabilities": kgVulns}, nil
				}
				return map[string]interface{}{"vulnerabilities": []interface{}{}}, nil
			}
			return map[string]interface{}{"vulnerabilities": matrix.FilterResolvedVulnerabilities(agent.DedupVulnerabilitiesDeterministic(vulns))}, nil
		}

		vulns, err := matrix.GetVulnerabilities()
		if err != nil {
			if !errors.Is(err, matrix.ErrDBNotInitialized) {
				log.Warnf("vulnerability query failed: %v", err)
				return nil, err
			}
			if s.kg != nil {
				var kgVulns []string
				for _, t := range s.kg.GetTargetsSnapshot() {
					kgVulns = append(kgVulns, t.Vulnerabilities...)
				}
				return map[string]interface{}{"vulnerabilities": kgVulns}, nil
			}
			return map[string]interface{}{"vulnerabilities": []interface{}{}}, nil
		}
		return map[string]interface{}{"vulnerabilities": matrix.FilterResolvedVulnerabilities(agent.DedupVulnerabilitiesDeterministic(vulns))}, nil
	})

	// 4. fire_starter_execute_module and fire_starter_execute_tool
	execHandler := func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		payload, _ := args["payload"].(map[string]interface{})
		if payload == nil {
			payload = make(map[string]interface{})
		}
		// Scope guard FIRST: refuse to point any technique at a target
		// outside the configured engagement scope (ip_whitelist plus the
		// configured target). Every host-ish key the executor honors must
		// pass the allow function — url, ip, and target (plus the same keys
		// of a nested payload map), mirroring agent's
		// isPayloadAllowedByIPWhitelist — so a bypass like
		// {"url": <in-scope>, "target": <out-of-scope>} is rejected. A
		// payload with none of these keys is rejected as well — it would
		// otherwise fall back to module defaults.
		candidates := make([]string, 0, 4)
		collect := func(value any) {
			if str, ok := value.(string); ok && strings.TrimSpace(str) != "" {
				candidates = append(candidates, str)
			}
		}
		collect(payload["url"])
		collect(payload["ip"])
		collect(payload["target"])
		if nested, ok := payload["payload"].(map[string]any); ok {
			collect(nested["url"])
			collect(nested["ip"])
			collect(nested["target"])
		}
		inScope := len(candidates) > 0
		if inScope {
			for _, candidate := range candidates {
				if !s.allow(candidate) {
					inScope = false
					break
				}
			}
		}
		if !inScope {
			return nil, fmt.Errorf("target out of scope")
		}
		if s.executor == nil {
			return nil, fmt.Errorf("executor not configured on MCP server")
		}
		moduleName, _ := args["module_name"].(string)
		if moduleName == "" {
			moduleName, _ = args["tool_name"].(string)
		}
		if moduleName == "" {
			return nil, fmt.Errorf("module_name or tool_name argument is required")
		}
		var logs []string
		result, err := s.executor.ExecuteByToolName(ctx, moduleName, payload, func(msg string) {
			logs = append(logs, msg)
		})
		if err != nil {
			return map[string]interface{}{
				"status": "error",
				"error":  err.Error(),
				"logs":   logs,
			}, nil
		}

		target, _ := payload["url"].(string)
		if target == "" {
			target, _ = payload["ip"].(string)
		}
		if target == "" {
			target, _ = payload["target"].(string)
		}
		if s.kg != nil && target != "" {
			_, _, _ = s.kg.ExtractIntelligence(ctx, nil, moduleName, target, payload, result)
		}

		return map[string]interface{}{
			"status": "success",
			"result": result,
			"logs":   logs,
		}, nil
	}

	s.RegisterTool(ToolDescriptor{
		Name:        "fire_starter_execute_module",
		Description: "Execute any registered security module technique directly against a target with payload parameters",
		InputSchema: execInputSchema,
	}, execHandler)

	s.RegisterTool(ToolDescriptor{
		Name:        "fire_starter_execute_tool",
		Description: "Execute a specific Fire Starter offensive security tool against a target (alias for fire_starter_execute_module)",
		InputSchema: execInputSchema,
	}, execHandler)

	// 5. fire_starter_list_modules and fire_starter_list_tools
	listHandler := func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		if s.executor == nil {
			return map[string]interface{}{"modules": []interface{}{}, "tools": []interface{}{}}, nil
		}
		tools := s.executor.Tools()
		list := make([]map[string]interface{}, 0, len(tools))
		for _, t := range tools {
			list = append(list, map[string]interface{}{
				"name":        t.Name,
				"description": t.Description,
				"technique":   t.Technique,
			})
		}
		return map[string]interface{}{"modules": list, "tools": list}, nil
	}

	s.RegisterTool(ToolDescriptor{
		Name:        "fire_starter_list_modules",
		Description: "List all available assessment modules and descriptions",
		InputSchema: execInputSchema,
	}, listHandler)

	s.RegisterTool(ToolDescriptor{
		Name:        "fire_starter_list_tools",
		Description: "List available automated offensive security tools and techniques (alias for fire_starter_list_modules)",
		InputSchema: execInputSchema,
	}, listHandler)

	// 6. fire_starter_get_target
	s.RegisterTool(ToolDescriptor{
		Name:        "fire_starter_get_target",
		Description: "Retrieve detailed target intelligence including vulnerabilities, open ports, and sitemap",
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		if s.kg == nil {
			return nil, fmt.Errorf("knowledge graph not configured")
		}
		targetValue, _ := args["target"].(string)
		if targetValue == "" {
			return nil, fmt.Errorf("target argument is required")
		}
		target, ok := s.kg.GetTarget(targetValue)
		if !ok {
			return map[string]interface{}{"status": "not_found"}, nil
		}
		var nodeCount int
		if target.SiteMap != nil {
			nodeCount = target.SiteMap.NodeCount()
		}
		return map[string]interface{}{
			"status":          "found",
			"value":           target.Value,
			"type":            target.Type,
			"score":           target.Score,
			"current_phase":   target.CurrentPhase,
			"open_ports":      target.OpenPorts,
			"tokens":          target.Tokens,
			"vulnerabilities": target.Vulnerabilities,
			"sitemap_nodes":   nodeCount,
		}, nil
	})
}

// isNotificationID reports whether raw is an absent, empty, or null JSON-RPC
// request ID — i.e. the request is a notification, which must not be answered.
func isNotificationID(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed == "" || trimmed == "null"
}

// ServeSTDIO reads JSON-RPC requests from reader and writes responses to writer
func (s *MCPServer) ServeSTDIO(reader io.Reader, writer io.Writer) error {
	var writerMu sync.Mutex
	scanner := bufio.NewScanner(reader)
	// Allow up to 10MB JSON-RPC message payloads instead of default 64KB
	const maxMessageSize = 10 * 1024 * 1024
	scanner.Buffer(make([]byte, 64*1024), maxMessageSize)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}

		var req JSONRPCRequest
		if err := json.Unmarshal(line, &req); err != nil {
			// Echo the raw request ID when one is extractable so the caller
			// can correlate the parse error; omit it otherwise.
			var rawID struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(line, &rawID)
			respBytes, _ := json.Marshal(JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      rawID.ID,
				Error: &JSONRPCError{
					Code:    -32700,
					Message: "Parse error",
				},
			})
			writerMu.Lock()
			_, _ = writer.Write(append(respBytes, '\n'))
			writerMu.Unlock()
			continue
		}

		// Notifications carry no response ID and get no response.
		if isNotificationID(req.ID) {
			continue
		}

		resp := s.handleRequest(context.Background(), req)
		respBytes, _ := json.Marshal(resp)
		writerMu.Lock()
		_, _ = writer.Write(append(respBytes, '\n'))
		writerMu.Unlock()
	}
	return scanner.Err()
}

func (s *MCPServer) handleRequest(ctx context.Context, req JSONRPCRequest) JSONRPCResponse {
	switch req.Method {
	case "tools/list":
		var toolList []ToolDescriptor
		for _, t := range s.tools {
			toolList = append(toolList, t.Descriptor)
		}
		sort.Slice(toolList, func(i, j int) bool {
			return toolList[i].Name < toolList[j].Name
		})
		resRaw, _ := json.Marshal(map[string]interface{}{
			"tools": toolList,
		})
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  resRaw,
		}

	case "tools/call":
		var params struct {
			Name      string                 `json:"name"`
			Arguments map[string]interface{} `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &JSONRPCError{Code: -32602, Message: "Invalid params"},
			}
		}

		tool, exists := s.tools[params.Name]
		if !exists {
			return JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &JSONRPCError{Code: -32601, Message: fmt.Sprintf("Tool %s not found", params.Name)},
			}
		}

		result, err := tool.Handler(ctx, params.Arguments)
		if err != nil {
			return JSONRPCResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &JSONRPCError{Code: -32000, Message: err.Error()},
			}
		}

		resRaw, _ := json.Marshal(result)
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  resRaw,
		}

	default:
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &JSONRPCError{Code: -32601, Message: "Method not found"},
		}
	}
}
