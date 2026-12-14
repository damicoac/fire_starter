# Test and Verification Guide

The project's verification workflow, and the checks worth running after code or documentation changes.

## 1. Full automated test suite

```bash
go test ./...
```

## 2. Focused package suites

```bash
go test ./src/agent ./src/matrix ./src/modules/...
```

## 3. CI expectations

GitHub Actions runs:

- Go `1.26.2`
- `go test ./...`
- `golangci-lint`

If local results differ from CI, check your Go version first.

## 4. High-value behavioral coverage

### Agent workflow (`src/agent/workflow.go`)

- Provider initialization and control-loop execution paths
- Recon-tool availability outside pure recon scoring
- Phase advancement gating on discovered evidence
- Submission and target-completion guardrails
- Efficiency-mode early exit

### Matrix execution (`src/executor/real_executor.go`)

- Technique-to-phase mapping
- Tool lookup by identifier and tool name
- Payload normalization helpers for strings and integers
- Automatic `ip`/`url` cross-population
- Module execution and result shaping
- Proof-of-concept propagation into `reproduction_steps`

### Knowledge graph and database (`src/matrix/knowledge_graph.go`, `src/matrix/store*.go`)

- Extraction from structured JSON and malformed text
- Deduplication of tokens, entities, and findings
- Vulnerability persistence, lifecycle status, and severity handling
- Concurrent update safety
- Scope filtering for newly discovered assets

### Modules (`src/modules/core`)

Representative detection and execution paths across the built-in technique set.

### Replay (`src/agent/replay_test.go`)

Replay verdict classification (`unchanged`, `changed`, `unreachable`, `no-evidence`) and the egress guard.

### MCP server (`src/mcp/mcp_test.go`)

JSON-RPC request handling and the connection scope guard.

## 5. Manual smoke test

Run a short engagement:

```bash
FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true go run ./cmd/fire_starter -target http://127.0.0.1 -max-iters 3 -verbose
```

Expected outcomes:

- The server starts and `http://127.0.0.1:8765/` serves the Web UI; the six tabs render in a browser. The process blocks until Ctrl+C.
- Logs show provider/model/target startup details.
- The agent attempts tool selection and execution; the scan is observable live in the browser.
- The run writes report and database artifacts when it finishes.

## 6. Environment checks

Verify the Go version:

```bash
go version
```

The project requires `go 1.26.2` or newer.

The § 5 smoke test additionally needs:

- `OPENROUTER_API_KEY` — the default provider (`openrouter`) fails fast without it
- `FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true` — loopback-resolving targets are dropped by default

Keyless alternative: append `-provider local -base-url http://127.0.0.1:11434` and point the target at a local OpenAI-compatible endpoint. The loopback opt-in still applies.

## 7. Documentation regression checklist

When docs or website content change, verify:

- Commands reference `./cmd/fire_starter`.
- Flag names match `cmd/fire_starter/main.go`.
- Loopback-target examples set `FIRE_STARTER_ALLOW_LOOPBACK_TARGET`.
- Config examples include current fields such as `efficiency_mode` and `target_domains` where relevant.
- Output artifact names match the code: `fire_starter_replay.md` on disk; report and exports stored in the scan record (`fire_starter_report.md`, `fire_starter_findings.json`, `fire_starter_findings.sarif` via the API).
- Module-development docs reference `src/modules/core`, not unsupported runtime paths.
- Web UI tab names and filter labels match `src/web/assets/js/state.js` (`TABS`, `LOG_FILTERS`, `FINDINGS_STATUS_CYCLE`).
- Website copy matches the current embedded-server architecture (Web UI client).
