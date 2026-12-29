package api

import (
	"encoding/json"
	"sort"
	"sync"
)

// The OpenAPI document is a pure function of the compile-time wire types in
// this package, so it is built and marshaled at most once per process.
var (
	openapiOnce   sync.Once
	openapiCached []byte
	openapiErr    error
)

// OpenAPISpec returns the fire_starter REST API contract as an OpenAPI 3.1
// document (application/json). It covers every route the server registers —
// the scans CRUD/SSE core and the read-only resources (kg, logs, config,
// findings, targets, sitemap, modules, config defaults, server info) — plus
// POST /api/v1/modules/{name}/execute. The document is the single source for
// codegen and interop; GET /api/v1/openapi.json serves it.
func OpenAPISpec() ([]byte, error) {
	openapiOnce.Do(func() {
		openapiCached, openapiErr = json.Marshal(buildOpenAPIDoc())
	})
	return openapiCached, openapiErr
}

// ── schema-map helpers ─────────────────────────────────────────────────────
// The spec is built as plain Go values so it stays readable next to the DTOs
// it mirrors; json.Marshal renders maps with sorted keys, keeping the output
// deterministic.

func sRef(name string) map[string]any {
	return map[string]any{"$ref": "#/components/schemas/" + name}
}

func sStr() map[string]any  { return map[string]any{"type": "string"} }
func sInt() map[string]any  { return map[string]any{"type": "integer"} }
func sNum() map[string]any  { return map[string]any{"type": "number"} }
func sBool() map[string]any { return map[string]any{"type": "boolean"} }
func sDT() map[string]any   { return map[string]any{"type": "string", "format": "date-time"} }

func sArr(items map[string]any) map[string]any {
	return map[string]any{"type": "array", "items": items}
}

// sObj builds an object schema; required lists the property names that must
// be present (sorted for deterministic output).
func sObj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		sort.Strings(required)
		s["required"] = required
	}
	return s
}

// sAny is the OpenAPI 3.1 empty schema: any JSON value. Used for raw JSON
// passthroughs (KGTarget.site_map) and module-defined input schemas.
func sAny() map[string]any { return map[string]any{} }

func sEnum(vals ...string) map[string]any {
	return map[string]any{"type": "string", "enum": vals}
}

// op starts one operation: operationId, summary, and tag. Callers add
// parameters/requestBody/responses.
func op(id, summary, tag string) map[string]any {
	return map[string]any{
		"operationId": id,
		"summary":     summary,
		"tags":        []string{tag},
	}
}

// content shapes one media-type entry.
func content(mediaType string, schema any) map[string]any {
	return map[string]any{mediaType: map[string]any{"schema": schema}}
}

func resp(desc string, c map[string]any) map[string]any {
	r := map[string]any{"description": desc}
	if c != nil {
		r["content"] = c
	}
	return r
}

// jsonErr is the unified /api/* error envelope: {"error": "<message>"}.
func jsonErr(desc string) map[string]any {
	return resp(desc, content("application/json", sRef("Error")))
}

func pathParam(name, desc string) map[string]any {
	return map[string]any{"name": name, "in": "path", "required": true, "description": desc, "schema": sStr()}
}

func queryParam(name, desc string, schema map[string]any) map[string]any {
	return map[string]any{"name": name, "in": "query", "required": false, "description": desc, "schema": schema}
}

// buildOpenAPIDoc assembles the whole document.
func buildOpenAPIDoc() map[string]any {
	const infoDescription = `fire_starter REST API: scan orchestration, engagement state, ` +
		`and direct module execution.

Trust model: there is NO authentication. The server binds 127.0.0.1 by ` +
		`default and trusts its network caller — expose it deliberately (reverse proxy, -addr). ` +
		`Cross-origin browser clients need -cors-origin. Every /api/* handler error uses ` +
		`the JSON envelope {"error": "..."} (sole exception: the SSE endpoint's ` +
		`non-streaming-writer fallback, unreachable on real servers).` +
		`
POST /api/v1/modules/{name}/execute is scope-guarded: payloads addressing ` +
		`hosts outside the engagement scope are rejected with 403 (loopback only by ` +
		`default; FIRE_STARTER_API_SCOPE_IPS widens the allow-set at startup), and a ` +
		`connect-time dial guard re-checks every resolved outbound connection. Module ` +
		`failures are reported as 200 {"status": "error", ...} — the module outcome is ` +
		`data, mirroring the MCP tool.

GET /api/v1/scans/{id}/logs serves the in-memory ring only: it returns {"logs":[]} ` +
		`after a server restart (logs are not persisted). Knowledge-graph snapshots, ` +
		`reports, findings, and per-target state come from the store and do survive restarts.`

	paths := map[string]any{
		"/healthz": map[string]any{
			"get": withResponses(op("getHealthz", "Liveness probe", "system"),
				map[string]any{"200": resp("Process is alive.", content("application/json", sObj(map[string]any{"status": sStr()})))},
			),
		},
		"/readyz": map[string]any{
			"get": withResponses(op("getReadyz", "Readiness probe (store ping)", "system"),
				map[string]any{
					"200": resp("Dependencies ready.", content("application/json", sObj(map[string]any{
						"status":  sStr(),
						"backend": sStr(),
					}, "status"))),
					"503": resp("A dependency is unreachable.", content("application/json", sObj(map[string]any{
						"status": sStr(),
						"error":  sStr(),
					}, "status", "error"))),
				},
			),
		},
		"/api/v1/openapi.json": map[string]any{
			"get": withResponses(op("getOpenAPISpec", "This document (JSON)", "system"),
				map[string]any{"200": resp("The OpenAPI 3.1 contract.", content("application/json", sAny()))},
			),
		},
		"/api/v1/openapi.yaml": map[string]any{
			"get": withResponses(op("getOpenAPISpecYAML", "This document (YAML)", "system"),
				map[string]any{"200": resp("The OpenAPI 3.1 contract, marshaled as YAML.", content("application/yaml", sAny()))},
			),
		},
		"/api/v1/scans": map[string]any{
			"get": withResponses(op("listScans", "List scans (newest first)", "scans"),
				map[string]any{"200": resp("Registry rows.", content("application/json", sObj(map[string]any{
					"scans": sArr(sRef("ScanSummary")),
				}, "scans")))},
			),
			"post": withResponses(op("createScan", "Create and start a scan", "scans"),
				map[string]any{
					"requestBody": map[string]any{
						"required": true,
						"content":  content("application/json", sRef("ScanConfig")),
					},
					"responses": map[string]any{
						// nested later via withResponses; written flat for clarity
					},
				},
			),
		},
		"/api/v1/scans/{id}": map[string]any{
			"get": withResponses(withParams(op("getScan", "One scan summary", "scans"),
				[]any{pathParam("id", "Scan ID.")}),
				map[string]any{
					"200": resp("The scan summary.", content("application/json", sRef("ScanSummary"))),
					"404": jsonErr("Unknown scan."),
				},
			),
			"delete": withResponses(withParams(op("deleteScan", "Delete a terminal scan's registry entry", "scans"),
				[]any{pathParam("id", "Scan ID.")}),
				map[string]any{
					"204": resp("Deleted.", nil),
					"404": jsonErr("Unknown scan."),
					"409": jsonErr("Scan is still running; stop it first."),
				},
			),
		},
		"/api/v1/scans/{id}/stop": map[string]any{
			"post": withResponses(withParams(op("stopScan", "Request a running scan to stop", "scans"),
				[]any{pathParam("id", "Scan ID.")}),
				map[string]any{
					"204": resp("Stop requested.", nil),
					"404": jsonErr("Unknown scan."),
					"409": jsonErr("Scan is not running."),
				},
			),
		},
		"/api/v1/scans/{id}/report": map[string]any{
			"get": withResponses(withParams(op("getScanReport", "Final markdown report", "scans"),
				[]any{pathParam("id", "Scan ID.")}),
				map[string]any{
					"200": resp("The markdown report.", content("text/markdown; charset=utf-8", sStr())),
					"404": jsonErr("Unknown scan or report not ready yet."),
				},
			),
		},
		"/api/v1/scans/{id}/findings.json": map[string]any{
			"get": withResponses(withParams(op("getScanFindingsJSON", "Machine-readable findings export", "scans"),
				[]any{pathParam("id", "Scan ID.")}),
				map[string]any{
					"200": resp("The findings JSON export (unredacted PoC evidence).", content("application/json", sAny())),
					"404": jsonErr("Unknown scan or export not ready yet."),
				},
			),
		},
		"/api/v1/scans/{id}/findings.sarif": map[string]any{
			"get": withResponses(withParams(op("getScanFindingsSARIF", "SARIF findings export", "scans"),
				[]any{pathParam("id", "Scan ID.")}),
				map[string]any{
					"200": resp("The SARIF 2.1.0 export.", content("application/sarif+json", sAny())),
					"404": jsonErr("Unknown scan or export not ready yet."),
				},
			),
		},
		"/api/v1/scans/{id}/events": map[string]any{
			"get": withResponses(withParams(op("streamScanEvents", "SSE stream: log/kg replay then live events", "scans"),
				[]any{pathParam("id", "Scan ID.")}),
				map[string]any{
					"200": resp("text/event-stream; frames are the worker protocol events (log, kg, finished, error, stopped).",
						content("text/event-stream", sStr())),
					"404": jsonErr("Unknown scan."),
				},
			),
		},
		"/api/v1/scans/{id}/kg": map[string]any{
			"get": withResponses(withParams(op("getScanKG", "Latest knowledge-graph snapshot", "scans"),
				[]any{pathParam("id", "Scan ID.")}),
				map[string]any{
					"200": resp("Byte-identical to the SSE kg event data.", content("application/json", sRef("KGSnapshot"))),
					"404": jsonErr("Unknown scan, or no snapshot exists yet (\"knowledge graph not available yet\")."),
				},
			),
		},
		"/api/v1/scans/{id}/logs": map[string]any{
			"get": withResponses(withParams(op("getScanLogs", "In-memory log ring", "scans"),
				[]any{pathParam("id", "Scan ID.")}),
				map[string]any{
					"200": resp("Buffered log entries; empty after a server restart (logs are not persisted).",
						content("application/json", sObj(map[string]any{"logs": sArr(sRef("LogEntry"))}, "logs"))),
					"404": jsonErr("Unknown scan."),
				},
			),
		},
		"/api/v1/scans/{id}/steer": map[string]any{
			"get": withResponses(withParams(op("listScanSteering", "The scan's operator steering history (always listable — audit trail)", "scans"),
				[]any{pathParam("id", "Scan ID.")}),
				map[string]any{
					"200": resp("Steering rows, ascending id.", content("application/json", sObj(map[string]any{
						"messages": sArr(sRef("SteeringMessage")),
					}, "messages"))),
					"404": jsonErr("Unknown scan."),
					"503": jsonErr("Store not configured."),
				},
			),
			"post": withResponses(withParams(op("steerScan",
				"Push operator steering to a running scan (DB-backed queue the worker polls each iteration)", "scans"),
				[]any{pathParam("id", "Scan ID.")}),
				map[string]any{
					"requestBody": map[string]any{
						"required":    true,
						"description": `{"message":"focus on auth endpoints"}` + " — trimmed to 1-4096 runes and appended to the scan's steering queue. Reads are cursor-based: a restarted worker re-reads the full history, so guidance holds for the whole scan.",
						"content":     content("application/json", sObj(map[string]any{"message": sStr()}, "message")),
					},
					"responses": map[string]any{
						"202": resp("Steering queued.", content("application/json", sRef("SteeringMessage"))),
						"400": jsonErr("Invalid JSON body, empty message, or message over 4096 runes."),
						"404": jsonErr("Unknown scan."),
						"409": jsonErr("Scan is not running."),
						"503": jsonErr("Store not configured."),
					},
				},
			),
		},
		"/api/v1/scans/{id}/config": map[string]any{
			"get": withResponses(withParams(op("getScanConfig", "The scan's effective config, secrets redacted", "scans"),
				[]any{pathParam("id", "Scan ID.")}),
				map[string]any{
					"200": resp("api_key and credential passwords are always \"****\".",
						content("application/json", sRef("ScanConfig"))),
					"404": jsonErr("Unknown scan."),
				},
			),
		},
		"/api/v1/findings": map[string]any{
			"get": withResponses(op("listFindings", "Store-wide vulnerability records", "findings"),
				map[string]any{
					"parameters": []any{
						queryParam("target", "Restrict to one target domain.", sStr()),
						queryParam("status", "Filter by lifecycle status.", sEnum("candidate", "confirmed", "disproven", "informational")),
						queryParam("severity", "Filter by severity.", sEnum("critical", "high", "medium", "low", "informational", "unknown")),
						queryParam("include_disproven", "Keep disproven records (dropped by default).", sBool()),
					},
					"responses": map[string]any{
						"200": resp("Deduplicated findings.", content("application/json", sObj(map[string]any{
							"findings": sArr(sRef("Finding")),
						}, "findings"))),
						"400": jsonErr("Invalid status or severity filter value."),
						"503": jsonErr("Store not configured."),
					},
				},
			),
		},
		"/api/v1/targets": map[string]any{
			"get": withResponses(op("listTargets", "Per-target engagement state", "targets"),
				map[string]any{
					"responses": map[string]any{
						"200": resp("Targets sorted by score (desc), then target (asc).", content("application/json", sObj(map[string]any{
							"targets": sArr(sRef("TargetState")),
						}, "targets"))),
						"503": jsonErr("Store not configured."),
					},
				},
			),
		},
		"/api/v1/targets/{domain}/sitemap": map[string]any{
			"get": withResponses(withParams(op("getTargetSitemap", "A target's site-map tree", "targets"),
				[]any{pathParam("domain", "Exact target domain.")}),
				map[string]any{
					"200": resp("Node count plus the raw site-map JSON.", content("application/json", sObj(map[string]any{
						"target":     sStr(),
						"node_count": sInt(),
						"site_map":   sAny(),
					}, "target", "node_count", "site_map"))),
					"404": jsonErr("Unknown target, or no sitemap recorded."),
				},
			),
		},
		"/api/v1/modules": map[string]any{
			"get": withResponses(op("listModules", "Executable technique catalog", "modules"),
				map[string]any{
					"responses": map[string]any{
						"200": resp("Catalog sorted by identifier.", content("application/json", sObj(map[string]any{
							"modules": sArr(sRef("ModuleInfo")),
						}, "modules"))),
					},
				},
			),
		},
		"/api/v1/modules/{name}/execute": map[string]any{
			"post": withResponses(withParams(op("executeModule",
				"Execute one technique against a payload (scope-guarded, MCP-equivalent)", "modules"),
				[]any{pathParam("name", "Module name from GET /api/v1/modules (e.g. decision_port_scanning).")}),
				map[string]any{
					"requestBody": map[string]any{
						"required": true,
						"description": "Module payload. Exactly one of ip, url, or payload at the top level; " +
							"target-bearing values are scope-checked before execution. The server process has no " +
							"OOB callback broker environment (workers get one via WorkerEnv), so OOB-dependent " +
							"techniques degrade here exactly as they do in MCP mode.",
						"content": content("application/json", sObj(sAnyProps())),
					},
					"responses": map[string]any{
						"200": resp("Module outcome (success or module-level error — both are data).",
							content("application/json", sRef("ModuleExecutionResult"))),
						"400": jsonErr("Invalid JSON body."),
						"403": jsonErr("Target out of scope."),
						"404": jsonErr("Unknown module."),
						"429": jsonErr("Too many concurrent module executions."),
						"500": jsonErr("Executor/transport configuration failure."),
					},
				},
			),
		},
		"/api/v1/module-jobs": map[string]any{
			"get": withResponses(op("listModuleJobs", "Asynchronous module jobs (newest first)", "modules"),
				map[string]any{
					"responses": map[string]any{
						"200": resp("Job snapshots, newest first.", content("application/json", sObj(map[string]any{
							"jobs": sArr(sRef("ModuleJob")),
						}, "jobs"))),
					},
				},
			),
			"post": withResponses(op("createModuleJob",
				"Execute one technique asynchronously: return immediately and poll the job", "modules"),
				map[string]any{
					"requestBody": map[string]any{
						"required": true,
						"description": `{"module":"<name from GET /api/v1/modules>","payload":{...}} — payload optional, defaults to {}. ` +
							"Jobs are in-memory: after a server restart a GET returns 404. Execution is capped at 600s and " +
							"shares the sync endpoint's concurrency limit (4; 429 beyond). The job runs detached from the " +
							"request context, so a client disconnect does not kill it; the dial guard, scope guard, and OOB " +
							"broker seam are installed exactly as for sync execution. A successful job is recorded in the " +
							"target's executed_techniques like an agent-run technique.",
						"content": content("application/json", sObj(sAnyProps())),
					},
					"responses": map[string]any{
						"202": resp("Job accepted and running.", content("application/json", sRef("ModuleJob"))),
						"400": jsonErr("Invalid JSON body or missing module."),
						"403": jsonErr("Target out of scope."),
						"404": jsonErr("Unknown module."),
						"429": jsonErr("Too many concurrent module executions (shared with the sync endpoint)."),
						"500": jsonErr("Executor/transport configuration failure."),
					},
				},
			),
		},
		"/api/v1/module-jobs/{job_id}": map[string]any{
			"get": withResponses(withParams(op("getModuleJob", "One module job snapshot", "modules"),
				[]any{pathParam("job_id", "Job ID from POST /api/v1/module-jobs.")}),
				map[string]any{
					"200": resp("The job snapshot.", content("application/json", sRef("ModuleJob"))),
					"404": jsonErr("Unknown job (jobs are in-memory: restart, retention prune, or deletion)."),
				},
			),
			"delete": withResponses(withParams(op("deleteModuleJob", "Cancel a running job, or delete a terminal one", "modules"),
				[]any{pathParam("job_id", "Job ID.")}),
				map[string]any{
					"202": resp("Cancellation requested (best-effort: a module that completes before observing the context keeps its terminal status).",
						content("application/json", sObj(map[string]any{"status": sStr()}))),
					"204": resp("Terminal job deleted.", nil),
					"404": jsonErr("Unknown job."),
				},
			),
		},
		"/api/v1/config/defaults": map[string]any{
			"get": withResponses(op("getConfigDefaults", "The server's default scan configuration", "config"),
				map[string]any{
					"responses": map[string]any{
						"200": resp("Defaults applied to POST /api/v1/scans when fields are absent.",
							content("application/json", sRef("ScanConfig"))),
					},
				},
			),
		},
		"/api/v1/server/info": map[string]any{
			"get": withResponses(op("getServerInfo", "Runtime posture", "server"),
				map[string]any{
					"responses": map[string]any{
						"200": resp("Build version, store backend, and scan capacity.",
							content("application/json", sRef("ServerInfo"))),
					},
				},
			),
		},
		"/api/v1/server/shutdown": map[string]any{
			"post": withResponses(op("shutdownServer", "Graceful shutdown request", "server"),
				map[string]any{
					"responses": map[string]any{
						"202": resp("Shutdown accepted; the response is written before the callback runs.",
							content("application/json", sObj(map[string]any{"status": sStr()}))),
						"500": jsonErr("Shutdown callback not configured."),
					},
				},
			),
		},
	}

	// POST /api/v1/scans responses (kept separate: it needs both requestBody
	// and responses under one operation map).
	createScan := paths["/api/v1/scans"].(map[string]any)["post"].(map[string]any)
	createScan["responses"] = map[string]any{
		"201": resp("Scan registered and worker started.", content("application/json", sRef("ScanSummary"))),
		"400": jsonErr("Invalid JSON body or policy-rejected config."),
		"409": jsonErr("A scan for this target is already running (includes existing_id)."),
		"503": jsonErr("Too many concurrent scans."),
	}

	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "fire_starter",
			"version":     "1.0",
			"description": infoDescription,
		},
		"servers": []any{},
		"tags": []any{
			map[string]any{"name": "scans", "description": "Scan registry, artifacts, and SSE streams"},
			map[string]any{"name": "findings", "description": "Store-wide vulnerability records"},
			map[string]any{"name": "targets", "description": "Per-target engagement state"},
			map[string]any{"name": "modules", "description": "Technique catalog and scoped execution"},
			map[string]any{"name": "config", "description": "Configuration discovery"},
			map[string]any{"name": "server", "description": "Runtime posture and shutdown"},
			map[string]any{"name": "system", "description": "Probes and the API contract itself"},
		},
		"paths":      paths,
		"components": map[string]any{"schemas": schemasDoc()},
	}
}

func withResponses(o map[string]any, responses map[string]any) map[string]any {
	o["responses"] = responses
	return o
}

func withParams(o map[string]any, params []any) map[string]any {
	o["parameters"] = params
	return o
}

// sAnyProps is the free-form payload schema for module execution: any object.
func sAnyProps() map[string]any { return map[string]any{} }

// schemasDoc defines components.schemas: the wire DTOs of this package.
// openapi_test.go's drift alarm pins each schema's property keys to the Go
// struct's json tags.
func schemasDoc() map[string]any {
	return map[string]any{
		"Credential": sObj(map[string]any{
			"username": sStr(),
			"password": sStr(),
		}, "username", "password"),
		"ScanConfig": sObj(map[string]any{
			"target":              sStr(),
			"target_domains":      sArr(sStr()),
			"provider":            sStr(),
			"model":               sStr(),
			"base_url":            sStr(),
			"api_key":             sStr(),
			"max_iters":           sInt(),
			"verbose":             sBool(),
			"efficiency_mode":     sBool(),
			"ip_whitelist":        sArr(sStr()),
			"rules_of_engagement": sStr(),
			"credentials":         sArr(sRef("Credential")),
			"db_uri":              sStr(),
			"tls_skip_verify":     sBool(),
			"oob_public_host":     sStr(),
			"fresh_run":           sBool(),
			"report_path":         sStr(),
		}),
		"ScanSummary": sObj(map[string]any{
			"id":           sStr(),
			"target":       sStr(),
			"provider":     sStr(),
			"model":        sStr(),
			"status":       sEnum("running", "finished", "error", "stopped"),
			"created_at":   sDT(),
			"finished_at":  sDT(),
			"error":        sStr(),
			"report_ready": sBool(),
			"result":       sStr(),
		}, "id", "target", "provider", "model", "status", "created_at", "report_ready"),
		"LogEntry": sObj(map[string]any{
			"category": sEnum("general", "tools", "chat", "errors"),
			"text":     sStr(),
		}, "category", "text"),
		"KGSnapshot": sObj(map[string]any{
			"v":                     sInt(),
			"targets":               map[string]any{"type": "object", "additionalProperties": sRef("KGTarget")},
			"vulnerability_records": sArr(sRef("KGVulnerability")),
		}, "v", "targets", "vulnerability_records"),
		"KGTarget": sObj(map[string]any{
			"value":           sStr(),
			"type":            sStr(),
			"score":           sInt(),
			"current_phase":   sStr(),
			"open_ports":      sArr(sInt()),
			"tokens":          sArr(sStr()),
			"vulnerabilities": sArr(sStr()),
			"credentials":     sArr(sRef("Credential")),
			"site_map":        sAny(),
		}, "value", "type", "score", "current_phase"),
		"KGVulnerability": sObj(map[string]any{
			// PascalCase keys: frozen mirror of matrix.VulnInfo's untagged
			// marshaling, byte-identical to the SSE kg payload.
			"TargetDomain":    sStr(),
			"Finding":         sStr(),
			"Status":          sStr(),
			"Severity":        sStr(),
			"VulnID":          sStr(),
			"TestCode":        sStr(),
			"Exploitable":     sStr(),
			"PoCResponse":     sStr(),
			"PoCStatus":       sInt(),
			"CVSSVector":      sStr(),
			"CVSSScore":       sNum(),
			"AttackTechnique": sStr(),
			"DateTime":        sDT(),
		}),
		"Finding": sObj(map[string]any{
			"vuln_id":          sStr(),
			"target_domain":    sStr(),
			"finding":          sStr(),
			"status":           sStr(),
			"severity":         sStr(),
			"test_code":        sStr(),
			"exploitable":      sStr(),
			"poc_status":       sInt(),
			"poc_response":     sStr(),
			"cvss_vector":      sStr(),
			"cvss_score":       sNum(),
			"attack_technique": sStr(),
			"date_time":        sDT(),
		}),
		"TargetState": sObj(map[string]any{
			"target":               sStr(),
			"type":                 sStr(),
			"current_phase":        sStr(),
			"score":                sInt(),
			"open_ports":           sArr(sInt()),
			"tokens":               sArr(sStr()),
			"credentials":          sArr(sRef("Credential")),
			"port_services":        map[string]any{"type": "object", "additionalProperties": sStr()},
			"sitemap_nodes":        sInt(),
			"executed_tools_count": sInt(),
			"executed_techniques":  sArr(sStr()),
		}, "target", "type", "current_phase", "score", "sitemap_nodes", "executed_tools_count"),
		"SteeringMessage": sObj(map[string]any{
			"id":         sInt(),
			"scan_id":    sStr(),
			"message":    sStr(),
			"created_at": sStr(),
		}, "id", "scan_id", "message", "created_at"),
		"ModuleJob": sObj(map[string]any{
			"job_id":       sStr(),
			"module":       sStr(),
			"status":       sEnum("running", "success", "error", "cancelled"),
			"submitted_at": sDT(),
			"finished_at":  sDT(),
			"result":       sStr(),
			"error":        sStr(),
			"logs":         sArr(sStr()),
		}, "job_id", "module", "status", "submitted_at", "logs"),
		"ModuleInfo": sObj(map[string]any{
			"name":         sStr(),
			"description":  sStr(),
			"identifier":   sStr(),
			"technique":    sStr(),
			"phase":        sStr(),
			"attack_id":    sStr(),
			"input_schema": sAny(),
		}, "name", "description", "identifier", "technique"),
		"ModuleExecutionResult": sObj(map[string]any{
			"status": sEnum("success", "error"),
			"result": sStr(),
			"error":  sStr(),
			"logs":   sArr(sStr()),
		}, "status", "logs"),
		"ServerInfo": sObj(map[string]any{
			"version":      sStr(),
			"backend":      sStr(),
			"max_scans":    sInt(),
			"active_scans": sInt(),
		}, "version", "backend", "max_scans", "active_scans"),
		"Error": sObj(map[string]any{
			"error": sStr(),
		}, "error"),
	}
}
