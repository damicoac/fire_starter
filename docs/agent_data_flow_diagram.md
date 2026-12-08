# Agent Data Flow and Architecture

Fire Starter uses an embedded-server orchestration model centered around a shared knowledge graph plus pluggable persistence (SQLite by default for the native binary, PostgreSQL in container deployments). The entrypoint in `cmd/fire_starter/main.go` opens the store and starts an embedded REST+SSE API server; the Bubble Tea TUI runs as that server's HTTP/SSE client, and every scan executes in its own worker subprocess while the orchestration layer evaluates targets.

## High-level data flow

```mermaid
flowchart TD
    CLI[CLI Entrypoint]
    Server[server.Server\nREST + SSE]
    TUI[Bubble Tea TUI]
    Worker[Scan Worker\nSubprocess]
    Orchestrator[RunAgent Orchestrator]
    KnowledgeGraph[(Knowledge Graph\nIn-Memory State)]
    Store[(Store\nSQLite / PostgreSQL / memory)]
    Report[Markdown Report\nfire_starter_report.md]
    Replay[Replay Mode\nfire_starter_replay.md]
    MCP[MCP STDIO Server]

    subgraph TargetLoop [Per-Target Agent Loop]
        Prompt[Prompt Assembly]
        LLM[Language Model]
        Tools[Registered Module Tools]
        Helper[Helper Sub-Agent]
    end

    CLI --> Server
    Server --> Worker
    Worker --> Orchestrator
    TUI -. REST .-> Server
    Server -. SSE .-> TUI
    CLI --> Replay
    CLI --> MCP
    MCP --> Tools
    MCP --> KnowledgeGraph
    Replay --> Store
    Orchestrator --> KnowledgeGraph
    Orchestrator --> Store
    Orchestrator --> TargetLoop
    KnowledgeGraph -. snapshot .-> Prompt
    Prompt --> LLM
    LLM --> Tools
    Tools --> KnowledgeGraph
    Tools --> Store
    LLM --> Helper
    Helper --> KnowledgeGraph
    Helper --> Store
    Orchestrator --> Report
    Server --> Store
```

## 1. Entrypoint and config loading

`cmd/fire_starter/main.go` performs the startup sequence:

- creates the default config
- loads a JSON config file when `-config` is provided
- applies CLI flag overrides
- opens the persistence store (SQLite `fire_starter.db` by default for the native binary, PostgreSQL in containers, or in-memory)
- constructs `server.Server` and starts the REST+SSE API server — embedded on a random loopback port (`127.0.0.1:0`) in the default mode, bound to `-addr` in `-serve` mode
- when `-target` or the config file names a target, auto-starts one scan through the same API path (`srv.StartScan(...)`) the TUI uses
- in the default mode, starts the Bubble Tea program, which drives that server as an HTTP/SSE client

Each scan runs in its own worker subprocess (`-scan-worker`, spawned by the server), so a crashing scan cannot take down the server or the TUI. All modes share this config loading; the complete flag list lives in [README § CLI flags](../README.md#cli-flags):

| Mode | Flag | Behavior |
| --- | --- | --- |
| Embedded TUI (default) | — | API server on `127.0.0.1:0` plus the TUI as its HTTP/SSE client; a configured target auto-starts one scan |
| Headless server | `-serve` | REST API + embedded Web UI on `-addr` (default `127.0.0.1:8765`), no TUI |
| Remote TUI client | `-server <url>` | The TUI drives a remote fire_starter API server |
| Replay | `-replay <db>` | Replays stored PoC requests against live targets (no LLM), writes `fire_starter_replay.md` |
| MCP server | `-mcp` | Model Context Protocol server over STDIO (JSON-RPC 2.0) |
| Healthcheck | `-healthcheck` | Probes the local `-serve` `/healthz` endpoint and exits 0/1 |

## 2. Orchestration layer

`src/agent/workflow.go` is the control plane.

It is responsible for:

- provider initialization for OpenRouter (default; requires `OPENROUTER_API_KEY`) and local OpenAI-compatible endpoints (`ollama` is an alias for `local`; `/v1` is auto-appended to the base URL when missing)
- target normalization and scope enforcement — loopback-resolving targets are dropped unless `FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true` is set (`src/matrix/knowledge_graph.go`)
- loading and scoring tools from the decision matrix
- driving per-target execution phases
- persisting vulnerabilities and execution logs
- generating the final markdown report
- startup catalog-drift validation that hard-fails on decisions.json ↔ registered-module ↔ phase mismatch
- persisted target-state restore at startup
- `-fresh` clearing of `target_state`, `executed_payloads`, and `vuln` rows for the target (execution logs retained)
- score-descending target scheduling under a shared global iteration budget
- post-loop helper pass

Efficiency mode is enabled by default. When left on, the target agent is allowed to aggressively skip low-value targets early.

## 3. Tool exposure and execution

`src/executor/tool_registry.go` converts decision definitions from the embedded `src/executor/decisions.json` into model-callable tools.

`src/executor/real_executor.go` then:

- resolves a tool back to its technique
- normalizes payload fields such as `ip` and `url`
- looks up a registered module factory in `src/modules/core`
- executes the module
- attaches proof-of-concept evidence captured via `BaseModule.RecordPoC(...)`

## 4. Knowledge graph, session management, and persistence

`src/matrix/knowledge_graph.go` tracks the evolving engagement state, including:

- discovered targets
- open ports and services
- session credentials, auth tokens, and automated cookie jar state
- vulnerability summaries and status details
- target phase transitions

Durable state persists through the pluggable `matrix.Store` interface (`src/matrix/store*.go`; SQLite, PostgreSQL, or in-memory backends, schema version 2, migrated automatically). PostgreSQL migrations run under a transaction-scoped advisory lock so concurrent processes never race the schema; the SQLite backend enables WAL journal mode for multi-process access (server + scan workers). Tables:

- `scans`: per-scan registry — target, status, config snapshot, timestamps, and the stored report/findings exports; scan history survives server restarts
- `vuln`: vulnerability lifecycle records with evidence and CVSS severity, attributed to their scan (`scan_id`)
- `execution_log`: execution log entries (`date_time`, `target_domain`, `json_output`, `scan_id`)
- `target_state`: per-target engagement state — phase, score, open ports, tokens, credentials, executed tools, port/service banners, and site map
- `executed_payloads`: payload-hash dedupe for executed requests

Tokens and credentials are persisted and restored on restart.

Session variants: an unauthenticated variant is always present, plus one `cred:N` variant per stored credential, capped at 3 concurrent variants and pinned by `session_id`.

Vulnerability records use an explicit lifecycle status:

- `candidate`: unconfirmed signal that still needs helper validation
- `confirmed`: validated security issue eligible for the main findings section
- `disproven`: tested signal that should not appear as a report finding
- `informational`: validated observation that should be appended separately from vulnerabilities

Severity is tracked separately as `critical`, `high`, `medium`, `low`, `informational`, or `unknown`. The old `processed` lifecycle field has been removed; `status` is the lifecycle source of truth.

This split keeps fast iteration state in memory while durable engagement state, including session tokens and credentials, is retained on disk.

## 5. Helper sub-agent flow

During deeper validation, the target loop can spawn a focused helper sub-agent for a specific finding. That helper gets the target, finding summary, available tools, session cookies/tokens, and current graph context so it can refine exploitability evidence and update the persistent vulnerability record.

Helper runs are capped at 5 turns with conversation history compacted to 6 messages. Helpers cannot call `target_completed`; helper-mode `log_vulnerability` updates the original record and cannot confirm a finding without at least one successful technique-tool run. A helper may supply an optional CVSS 3.1 vector whose computed base severity overrides free-text severity. Exhausted turns mark the record `disproven`; interrupted runs leave the candidate in place for re-validation. After the main loop finishes, a post-loop pass covers candidates from this run's scheduled targets.

## 6. Report generation

At the end of a run, the workflow:

1. collects and deduplicates persisted records: a deterministic pass, then one validated LLM merge pass with a deterministic fallback
2. asks the configured model for a narrative report using a prompt that forbids reproduction commands and promoting non-confirmed records
3. on narrative failure, falls back to a report headed `Engagement Completed (Failed to generate narrative report).` with a confirmed-only summary
4. appends the informational section
5. appends a redacted JSON knowledge graph dump
6. writes `fire_starter_report.md` (0600)
7. when at least one confirmed or informational finding exists, also writes `fire_starter_findings.json` and `fire_starter_findings.sarif`

## 7. TUI data flow

The TUI in `src/tui` is an HTTP/SSE client of the API server. `tui.Client` lists, creates, stops, and deletes scans (`ListScans`, `CreateScan`, `StopScan`, `DeleteScan`), fetches the finished report (`GetReport`), and subscribes to the per-scan SSE stream (`Stream`). The stream translates server events into TUI messages — log entries, knowledge-graph updates, scan completion, and errors — and reconnects with exponential backoff; the server replays missed events, so reconnects are lossless. A periodic registry poll refreshes the scan list.

The UI provides a 6-tab layout (Scans, Logs, Targets, Sitemap, Findings, Report) with log category filtering (`All`, `Tools`, `Chat`, `Errors`), summary collapsing, and interactive target inspection. Replay, MCP, and `-serve` modes run without a TUI.
