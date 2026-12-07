# Agent Data Flow and Architecture

Fire Starter uses a CLI-first orchestration model centered around a shared knowledge graph plus PostgreSQL-backed persistence. The entrypoint in `cmd/fire_starter/main.go` launches the Bubble Tea interface, initializes the agent workflow, and streams execution state into the UI while the orchestration layer evaluates targets.

## High-level data flow

```mermaid
flowchart TD
    CLI[CLI Entrypoint]
    TUI[Bubble Tea TUI]
    Orchestrator[RunAgent Orchestrator]
    KnowledgeGraph[(Knowledge Graph\nIn-Memory State)]
    Postgres[(PostgreSQL DB\nfire_starter)]
    Report[Markdown Report\nfire_starter_report.md]
    Replay[Replay Mode\nfire_starter_replay.md]
    MCP[MCP STDIO Server]

    subgraph TargetLoop [Per-Target Agent Loop]
        Prompt[Prompt Assembly]
        LLM[Language Model]
        Tools[Registered Module Tools]
        Helper[Helper Sub-Agent]
    end

    CLI --> TUI
    CLI --> Orchestrator
    CLI --> Replay
    CLI --> MCP
    MCP --> Tools
    MCP --> KnowledgeGraph
    Replay --> Postgres
    Orchestrator --> KnowledgeGraph
    Orchestrator --> Postgres
    Orchestrator --> TargetLoop
    KnowledgeGraph -. snapshot .-> Prompt
    Prompt --> LLM
    LLM --> Tools
    Tools --> KnowledgeGraph
    Tools --> Postgres
    LLM --> Helper
    Helper --> KnowledgeGraph
    Helper --> Postgres
    Orchestrator --> Report
    KnowledgeGraph --> TUI
    Orchestrator --> TUI
```

## 1. Entrypoint and config loading

`cmd/fire_starter/main.go` performs the startup sequence:

- creates the default config
- loads a JSON config file when `-config` is provided
- applies CLI flag overrides
- validates that a target exists
- starts the Bubble Tea program
- launches `agent.RunAgent(...)` in a goroutine

The current user-facing flags are:

- `-config`
- `-target`
- `-provider`
- `-model`
- `-base-url`
- `-max-iters`
- `-verbose`
- `-efficiency`
- `-insecure-tls`
- `-oob-host`
- `-fresh`
- `-replay`
- `-mcp`

Three run modes share this config loading: the default TUI engagement, replay mode (`-replay`, no LLM), and MCP server mode (`-mcp`, STDIO JSON-RPC 2.0).

## 2. Orchestration layer

`src/agent/workflow.go` is the control plane.

It is responsible for:

- provider initialization for OpenAI, Anthropic, Gemini, and local OpenAI-compatible endpoints, with provider aliases (`ollama` routes to an OpenAI-compatible client with `/v1` auto-appended to the base URL; `google` routes to Gemini)
- target normalization and scope enforcement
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

`src/matrix/tool_registry.go` converts decision definitions into model-callable tools.

`src/matrix/real_executor.go` then:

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

`src/matrix/db.go` persists state to the configured PostgreSQL database (schema version 1, migrated automatically):

- `vuln`: vulnerability lifecycle records with evidence and CVSS severity
- `execution_log`: execution log entries (`date_time`, `target_domain`, `json_output`)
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

The TUI in `src/tui` receives two message streams:

- execution logs written through the program writer
- knowledge graph updates serialized to JSON

The UI provides a 5-tab layout (Logs, Targets, Sitemap, Findings, Report) with log category filtering (`All`, `Tools`, `Chat`, `Errors`), summary collapsing, and interactive target inspection. Replay and MCP modes run without a TUI.
