<div align="center">
  <h1>🔥 Fire Starter 🔥</h1>
  <p><strong>Autonomous security assessment agent for authorized environments</strong></p>

  <p>
    <a href="https://github.com/damicoac/fire_starter/actions/workflows/ci.yml"><img src="https://github.com/damicoac/fire_starter/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
    <a href="https://github.com/damicoac/fire_starter/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License"></a>
  </p>
</div>

---

Fire Starter is a Go-based autonomous security assessment agent built for authorized testing. It combines a phase-aware agent loop, a shared knowledge graph, modular test execution, a Bubble Tea terminal UI, and report generation that leaves both an executive summary and reproducible technical evidence on disk.

## Key features

- Phase-aware autonomous workflow driven by `src/matrix/decisions.json`
- Bubble Tea TUI with five tabs — live execution logs, target inspector, site map, findings table, and report viewer — plus log category filtering and summary collapsing
- Session Cookie Jar tracking and bearer token management with auth retry throttling
- Formal vulnerability lifecycle tracking (`candidate`, `confirmed`, `informational`, `disproven`) and separate severity scoring (`critical`, `high`, `medium`, `low`, `informational`, `unknown`)
- Dedicated assessment confidence evaluation (`src/modules/core/assessment_confidence.go`) to prevent false positives
- Modular Go execution layer with self-registering module factories in `src/modules/core`
- Shared knowledge graph that tracks targets, open ports, session credentials, tokens, and vulnerability evidence
- Postgres-backed persistence for execution logs, vulnerability records, and per-target engagement state (phase, executed tools, credentials, site map)
- Markdown report output in `fire_starter_report.md` separating confirmed vulnerabilities from informational findings
- Configurable provider support for OpenAI, Anthropic, Gemini, and local OpenAI-compatible endpoints (ollama and google are accepted as aliases for local and gemini)
- Optional efficiency mode for aggressively triaging low-value targets

## Safety and scope

Use this project only against systems you own or are explicitly authorized to assess.
The agent performs active security testing and should be run only within approved rules of engagement.

## Install and build

### Prerequisites

- Go `1.26.2` or newer
- Provider credentials for the selected backend:
  - `OPENAI_API_KEY` for `-provider openai`
  - `ANTHROPIC_API_KEY` for `-provider anthropic`
  - `GEMINI_API_KEY` for `-provider gemini`
- No cloud credential is required when using a local OpenAI-compatible endpoint via `-provider local`

### Build

```bash
git clone https://github.com/damicoac/fire_starter.git
cd fire_starter
go mod tidy
go build -o fire_starter ./cmd/fire_starter
```

## Run Fire Starter

### Minimal run

```bash
./fire_starter -target http://127.0.0.1
```

### Explicit provider and iteration settings

```bash
./fire_starter \
  -target http://127.0.0.1 \
  -provider openai \
  -model gpt-4o \
  -max-iters 15 \
  -verbose
```

### With a local OpenAI-compatible endpoint

```bash
./fire_starter \
  -target http://127.0.0.1 \
  -provider local \
  -model llama3.1 \
  -base-url http://127.0.0.1:11434
```

### Replay stored findings

```bash
./fire_starter -replay "postgres://postgres:fire_starter@127.0.0.1:5433/fire_starter?sslmode=disable"
```

Re-issues stored proof-of-concept requests against live targets without a provider or model and writes `fire_starter_replay.md` with per-finding verdicts (`unchanged`, `changed`, `unreachable`, `no-evidence`). The flag value is the DSN of the findings Postgres database — the same connection string the app reads from `FIRE_STARTER_DB_URI` (then `DATABASE_URL`, then the built-in default above).

### Expose tools to an MCP client

```bash
./fire_starter -mcp -config agent_config.json
```

MCP clients launch the binary and speak JSON-RPC 2.0 over STDIO; scope is enforced per the `-mcp` flag description above.

## Database

Fire Starter stores its persisted state (findings, execution logs, per-target engagement state) in PostgreSQL; the legacy `fire_starter.db` SQLite file is no longer read or written and any existing file is left untouched.

Start a local PostgreSQL container with the bundled helper (Apple `container` preferred, Docker fallback; data survives restarts):

```bash
scripts/start-db.sh start    # also: stop | restart | status | logs
```

The app reads its connection string from `FIRE_STARTER_DB_URI` and fails fast at startup if the database is unreachable. If that happens, run `scripts/start-db.sh status` (or `container logs fire-starter-postgres`) and start the database before rerunning. `deploy-container.sh` brings the database up and wires the DSN automatically.

| Variable | Default | Purpose |
|---|---|---|
| `FIRE_STARTER_DB_URI` | set automatically by `deploy-container.sh` | PostgreSQL connection URI the app connects with |
| `FIRE_STARTER_PG_PORT` | `5433` | host port for the PostgreSQL container (mapped to 5432, loopback only) |
| `FIRE_STARTER_PG_DATA` | `~/fire_starter_postgres` | host directory backing `/var/lib/postgresql/data` |
| `FIRE_STARTER_PG_PASSWORD` | `fire_starter` | PostgreSQL superuser password |

Lower-level knobs (`PG_CONTAINER_NAME`, `PG_IMAGE`, `DB_NAME`, `DB_USER`, `DB_PASS`, `CONTAINER_BIN`) are honored by `scripts/start-db.sh` as well. Schema migrations are applied by the binary itself when it opens the database; the script only creates it.

## CLI flags

- `-config <path>`: load JSON configuration from disk
- `-target <ip-or-url>`: target to assess
- `-provider <openai|anthropic|gemini|local>`: select the language model provider (`ollama` aliases `local`, `google` aliases `gemini`)
- `-model <model-id>`: provider model identifier
- `-base-url <url>`: custom provider base URL, mainly for local or proxied OpenAI-compatible endpoints; for local/ollama endpoints a missing `/v1` suffix is appended automatically
- `-max-iters <int>`: maximum control-loop iterations
- `-verbose`: enable debug logging
- `-efficiency=false`: disable aggressive target triage; efficiency mode defaults to enabled
- `-insecure-tls`: skip TLS certificate verification (for self-signed lab endpoints only)
- `-oob-host <host[:port]>`: public host of this scanner reachable by targets for out-of-band (OOB) callbacks. Defaults to loopback-safe behavior; required for blind SSRF/SSTI/XXE testing against remote targets, where the target must be able to reach the scanner's callback listener (e.g. via port forwarding or DNS pointing at the scanner). Can also be set via `oob_public_host` in the config file.
- `-fresh`: start a clean assessment: clear the target's persisted engagement state (phase, executed tools, sitemap, findings) before running. Default behavior resumes the previous run.
- `-replay <db-path>`: replay stored finding evidence against live targets and write `fire_starter_replay.md` (verdicts: unchanged/changed/unreachable/no-evidence). Requires no provider or model; mutually exclusive with `-target`.
- `-mcp`: run as a Model Context Protocol (MCP) server over STDIO instead of the TUI, exposing the knowledge graph, sitemap, vulnerabilities, target state, and module execution as MCP tools (`tools/list`, `tools/call`; newline-delimited JSON-RPC 2.0). Without `-config` only loopback targets are accepted; with `-config` the allowed set is `ip_whitelist` plus the configured target's resolved IPs.

## TUI navigation

The workbench has five full-screen tabs — **Logs | Targets | Sitemap | Findings | Report** — with a persistent top bar (elapsed time, target and severity counters, phase badges) and one consistent keymap. The mouse wheel scrolls the focused pane and clicking the tab bar switches tabs.

- `1`–`5` or `Tab` / `Shift+Tab`: switch tabs
- `Up` / `Down` or `k` / `j`: scroll the focused pane or move the selection
- `?`: toggle the full help overlay (any key dismisses it)
- Logs: `f` cycles log category filters (`All`, `Tools`, `Chat`, `Errors`); `g` toggles collapsing tool execution summaries
- Targets: `m` reveals masked secrets in the inspector; `/` filters the target list
- Sitemap: `Space` / `l` / `Enter` / `→` expands, `h` collapses or jumps to the parent, `x` cycles status filters (`All`, `No 3xx`, `No 4xx+`), `t` cycles targets
- Findings: `s` cycles finding status filters
- `q` or `Ctrl+C`: quit

## Configuration file

Example config:

```json
{
  "target": "http://192.168.1.100",
  "target_domains": [
    "app.example.internal",
    "api.example.internal"
  ],
  "provider": "openai",
  "model": "gpt-4o",
  "base_url": "",
  "max_iters": 50,
  "verbose": false,
  "efficiency_mode": true,
  "db_uri": "",
  "tls_skip_verify": false,
  "oob_public_host": "",
  "fresh_run": false,
  "ip_whitelist": [
    "192.168.1.100",
    "192.168.1.101"
  ],
  "rules_of_engagement": "Only test systems explicitly authorized by this engagement. Do not perform denial-of-service activity. Stop and report immediately if unintended impact is observed.",
  "credentials": [
    {
      "username": "admin",
      "password": "admin123"
    }
  ]
}
```

Notes:

- CLI flags override config values.
- `max_iterations` is still accepted as a legacy alias for `max_iters` when loading JSON.
- If `ip_whitelist` is empty, discovery is not IP-restricted.
- `db_uri`, `tls_skip_verify`, `oob_public_host`, and `fresh_run` are the config-file counterparts of the run behaviors above; explicit flags override config values. Empty `db_uri` resolves via `FIRE_STARTER_DB_URI`, then `DATABASE_URL`, then the built-in default.

## Runtime outputs

When an engagement runs successfully, Fire Starter writes:

- `fire_starter_report.md`: final markdown report — confirmed vulnerabilities, a separate informational findings section, and a redacted knowledge graph dump
- vulnerability lifecycle records, execution logs, per-target engagement state (phase, executed tools, credentials, port/service banners, site map), and executed-payload dedupe are persisted in the configured Postgres database (schema v1 baseline; the SQLite `fire_starter.db` is no longer used and is left untouched)
- `fire_starter_findings.json` and `fire_starter_findings.sarif`: machine-readable exports written when at least one confirmed or informational finding exists; the JSON includes full unredacted PoC evidence, the SARIF maps critical/high → `error`, medium/low → `warning`, else `note`
- `fire_starter_replay.md`: replay-mode verdict report (only with `-replay`)

All run artifacts are written with 0600 permissions.

Confirmed module-level proof-of-concept data is carried into vulnerability logging so technical evidence can be retained separately from the final narrative report. Vulnerability lifecycle is tracked as `candidate`, `confirmed`, `disproven`, or `informational`, with severity tracked separately as `critical`, `high`, `medium`, `low`, `informational`, or `unknown`; only `confirmed` records are treated as vulnerabilities in the main section of the final report, while `informational` records are always appended in a separate section.

## Architecture at a glance

1. `cmd/fire_starter/main.go` parses flags, loads config, and starts the TUI.
2. `src/agent/workflow.go` initializes the provider, orchestrates targets, manages session cookie state, restores persisted target state at startup (cleared by `-fresh`), and spawns helper sub-agents for candidate verification.
3. `src/matrix/tool_registry.go` exposes tools from the decision matrix.
4. `src/matrix/real_executor.go` maps techniques to registered module factories in `src/modules/core`.
5. `src/matrix/knowledge_graph.go` aggregates execution results, extracted intelligence, session credentials, and vulnerability evidence.
6. `src/matrix/db.go` provides PostgreSQL backend persistence for vulnerability lifecycle states and execution logs.
7. `src/agent/replay.go` re-executes stored PoC evidence in replay mode.
8. `src/mcp/mcp_server.go` exposes modules and engagement state to MCP clients over STDIO JSON-RPC.

## Module development

To add a new built-in technique:

1. Add the technique metadata to `src/matrix/decisions.json`.
2. Implement a module factory in `src/modules/core`.
3. Register it with `RegisterModule(...)` in an `init()` function.
4. Add targeted `_test.go` coverage for the new behavior.

See `docs/building_modules.md` for a fuller developer workflow.

## Testing

Primary verification command:

```bash
go test ./...
```

Useful focused suites:

```bash
go test ./src/agent ./src/matrix ./src/modules/...
```

CI also runs `golangci-lint` with Go `1.26.2`.

## Documentation

- `docs/quick_start.md`: user setup and usage guide
- `docs/test.md`: verification workflow
- `docs/building_modules.md`: module authoring guide
- `docs/agent_data_flow_diagram.md`: orchestration and data flow overview
- `docs/notes.md`: internal code-review notes
- `CONTRIBUTING.md`: contribution expectations
- `SECURITY.md`: vulnerability reporting policy

## License

[MIT License](LICENSE)
