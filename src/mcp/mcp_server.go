package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"sort"
	"strings"
	"sync"

	"fire_starter/src/agent"
	"fire_starter/src/executor"
	"fire_starter/src/matrix"
	"fire_starter/src/scope"

	"github.com/charmbracelet/log"
)

type ToolHandler func(ctx context.Context, args map[string]interface{}) (interface{}, error)

type RegisteredTool struct {
	Descriptor ToolDescriptor
	Handler    ToolHandler
}

type MCPServer struct {
	kg       *matrix.KnowledgeGraph
	executor *executor.Real
	tools    map[string]RegisteredTool
	// guard is the engagement-scope guard consulted before every module
	// execution; AllowPayload rejects any target-bearing payload value that
	// resolves outside the scope, fail-closed. NewMCPServer falls back to a
	// loopback-only guard when nil is passed.
	guard *scope.Guard
}

// NewMCPServer builds an MCP server. guard is the scope guard consulted by
// the module-execution tools; passing nil selects the loopback-only
// deny-by-default guard (with no declared engagement scope, nothing outside
// the operator's own machine may be attacked).
func NewMCPServer(kg *matrix.KnowledgeGraph, executor *executor.Real, guard *scope.Guard) *MCPServer {
	if guard == nil {
		guard = scope.NewLoopbackGuard()
	}
	server := &MCPServer{
		kg:       kg,
		executor: executor,
		tools:    make(map[string]RegisteredTool),
		guard:    guard,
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

// kgFallbackVulns builds the DB-uninitialized vulnerability fallback from
// Knowledge Graph state: with a configured KG the pre-collected slice is
// returned as-is (nil when no matching target exists), without one the
// fallback is an empty list.
func (s *MCPServer) kgFallbackVulns(kgVulns []string) map[string]interface{} {
	if s.kg == nil {
		return map[string]interface{}{"vulnerabilities": []interface{}{}}
	}
	return map[string]interface{}{"vulnerabilities": kgVulns}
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
				var kgVulns []string
				if s.kg != nil {
					if t, ok := s.kg.GetTarget(targetFilter); ok {
						kgVulns = append(kgVulns, t.Vulnerabilities...)
					}
				}
				return s.kgFallbackVulns(kgVulns), nil
			}
			return map[string]interface{}{"vulnerabilities": matrix.FilterResolvedVulnerabilities(agent.DedupVulnerabilitiesDeterministic(vulns))}, nil
		}

		vulns, err := matrix.GetVulnerabilities()
		if err != nil {
			if !errors.Is(err, matrix.ErrDBNotInitialized) {
				log.Warnf("vulnerability query failed: %v", err)
				return nil, err
			}
			var kgVulns []string
			if s.kg != nil {
				for _, t := range s.kg.GetTargetsSnapshot() {
					kgVulns = append(kgVulns, t.Vulnerabilities...)
				}
			}
			return s.kgFallbackVulns(kgVulns), nil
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
		// outside the configured engagement scope. The guard walks every
		// target-bearing key of the payload — url, ip, target, targets,
		// host, domain, ... — including values nested in maps/slices and
		// comma-separated strings, so a bypass like {"url": <in-scope>,
		// "targets": [<out-of-scope>]} is rejected. A payload with no
		// target-bearing keys passes this check-time guard; the
		// connect-time dial guard (installed on the shared transport via
		// core.ConfigureTransport) closes that gap on the actual dialed
		// address, so module defaults can still never egress out of scope.
		if err := s.guard.AllowPayload(payload); err != nil {
			return nil, fmt.Errorf("target out of scope: %w", err)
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

// ServeSTDIO reads JSON-RPC requests from reader and writes responses to
// writer. Every request is served in its own goroutine so a slow tool cannot
// head-of-line-block the stdio pipe; responses are serialized through one
// writer mutex and may interleave — MCP clients correlate responses by ID,
// so out-of-order delivery relative to requests is allowed. Closing the
// reader (EOF or read error) cancels every in-flight request's derived
// context before ServeSTDIO returns.
func (s *MCPServer) ServeSTDIO(reader io.Reader, writer io.Writer) error {
	var writerMu sync.Mutex
	var wg sync.WaitGroup
	// serverCtx is canceled on scanner loop exit (EOF or read error) so
	// aborted in-flight tool handlers stop instead of leaking past return.
	serverCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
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

		// Notifications carry no response ID and get no response, so
		// "notifications/initialized" is a natural no-op.
		if isNotificationID(req.ID) {
			continue
		}

		wg.Add(1)
		go func(req JSONRPCRequest) {
			defer wg.Done()
			resp := s.handleRequest(serverCtx, req)
			respBytes, _ := json.Marshal(resp)
			writerMu.Lock()
			_, _ = writer.Write(append(respBytes, '\n'))
			writerMu.Unlock()
		}(req)
	}
	cancel()
	wg.Wait()
	return scanner.Err()
}

func (s *MCPServer) handleRequest(ctx context.Context, req JSONRPCRequest) JSONRPCResponse {
	switch req.Method {
	case "initialize":
		// Minimal spec-conformant handshake so MCP clients can connect.
		resRaw, _ := json.Marshal(map[string]interface{}{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
		})
		return JSONRPCResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  resRaw,
		}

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

		result, err := invokeToolHandler(ctx, tool.Handler, params.Arguments)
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

// invokeToolHandler runs a registered tool handler with panic containment: a
// panicking module must not take down the whole MCP server process, so the
// panic converts into an error surfaced as a JSON-RPC -32000 response and
// the stack is kept in the debug log.
func invokeToolHandler(ctx context.Context, handler ToolHandler, args map[string]interface{}) (result interface{}, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Debugf("tool panic stack: %s", debug.Stack())
			err = fmt.Errorf("tool panicked: %v", r)
		}
	}()
	return handler(ctx, args)
}
