<div align="center">
  <h1>🔥 Fire Starter 🔥</h1>
  <p><strong>Autonomous security assessment agent for authorized environments</strong></p>

  <p>
    <a href="https://github.com/damicoac/fire_starter/actions/workflows/ci.yml"><img src="https://github.com/damicoac/fire_starter/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
    <a href="https://github.com/damicoac/fire_starter/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License"></a>
  </p>
</div>

---

Fire Starter is an autonomous security assessment agent written in Go. Give it an authorized target and it maps the attack surface, picks and runs checks, and writes a report with an executive summary and the technical evidence behind each finding.

## Key features

- Phase-aware autonomous workflow driven by `src/executor/decisions.json`, embedded in the binary
- Embedded Web UI at `/` with six tabs (Scans, Logs, Targets, Sitemap, Findings, Report), keyboard shortcuts, log category filters, and collapsible tool summaries
- Session cookie jar and bearer token management, with throttled authentication retries
- Vulnerability lifecycle tracking (`candidate`, `confirmed`, `informational`, `disproven`), with severity scored separately (`critical`, `high`, `medium`, `low`, `informational`, `unknown`)
- Assessment confidence scoring in `src/modules/core/assessment_confidence.go` to catch false positives
- Modular Go execution layer; module factories self-register in `src/modules/core`
- Shared knowledge graph tracking targets, open ports, session credentials, tokens, and vulnerability evidence
- Pluggable persistence (`matrix.Store`): pure-Go SQLite (`fire_starter.db`) by default for the native binary, PostgreSQL by default for the container stack
- Markdown reports plus JSON and SARIF exports, stored in the database and optionally mirrored on disk
- Provider support for OpenRouter and local OpenAI-compatible endpoints; `ollama` is an alias for `local`
- Efficiency mode, on by default, that triages low-value targets early

## Safety and scope

Run Fire Starter only against systems you own or are explicitly authorized to assess. The agent performs active security testing. Keep it inside approved rules of engagement.

## Install and build

### Prerequisites

- Go `1.26.2` or newer
- Provider credentials for the selected backend:
  - `OPENROUTER_API_KEY` for `-provider openrouter`
- No cloud credential is needed with a local OpenAI-compatible endpoint (`-provider local`)
- Loopback targets (e.g. `-target http://127.0.0.1`) are dropped unless `FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true` is set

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
FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true ./fire_starter -target http://127.0.0.1
```

Without that opt-in, loopback-resolving targets are dropped by design.

### Explicit provider and iteration settings

```bash
FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true ./fire_starter \
  -target http://127.0.0.1 \
  -provider openrouter \
  -model openai/gpt-4o \
  -max-iters 15 \
  -verbose
```

### With a local OpenAI-compatible endpoint

```bash
FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true ./fire_starter \
  -target http://127.0.0.1 \
  -provider local \
  -model llama3.1 \
  -base-url http://127.0.0.1:11434
```

### Replay stored findings

```bash
./fire_starter -replay fire_starter.db
./fire_starter -replay "postgres://user:pass@host:5432/fire_starter?sslmode=disable"
```

Replay re-issues stored proof-of-concept requests against live targets. It needs no provider or model. It writes `fire_starter_replay.md` with one verdict per finding: `unchanged`, `changed`, `unreachable`, or `no-evidence`. The flag value is the database the scans wrote to, in the same URI or SQLite path forms `-db-uri` accepts. The backend is auto-detected from the value. `-replay` and `-target` are mutually exclusive.

### Expose tools to an MCP client

```bash
./fire_starter -mcp -config agent_config.json
```

MCP clients launch the binary and speak JSON-RPC 2.0 over STDIO. Target scope is loopback-only unless `-config` widens it (see [CLI flags](#cli-flags)).

## Database & Deployment

Fire Starter persists through a pluggable database layer (`matrix.Store`) with two default operating modes:

- **Native Go binary** — REST API plus embedded Web UI on `127.0.0.1:8765` (override with `-addr`), backed by a local pure-Go SQLite file (`sqlite://fire_starter.db`). No external setup: build and run `./fire_starter`.
- **Containerized Server + Web UI** (`Containerfile` / `compose.yaml`) — listens on `0.0.0.0:8765` (override with `PORT` / `FIRE_STARTER_ADDR`) with PostgreSQL (`FIRE_STARTER_DB_BACKEND=postgres`).

### Quick container stack (local or cloud VM)

```bash
cp .env.example .env
# Set your LLM provider key in .env
docker compose up -d --build
# Open http://127.0.0.1:8765/
```

CI publishes a prebuilt multi-arch image to `ghcr.io/damicoac/fire_starter`. Run it directly, or set `FIRE_STARTER_IMAGE=ghcr.io/damicoac/fire_starter:main` in `.env` instead of building (see [docs/deployment.md](docs/deployment.md)).

For HTTPS on a cloud VM (`--profile tls`), external managed databases (`compose.external-db.yaml`), local Ollama (`--profile local-llm`), hardening, and custom database backends, see [docs/deployment.md](docs/deployment.md).

| Variable | Default | Purpose |
|---|---|---|
| `FIRE_STARTER_DB_BACKEND` | `sqlite` (native) / `postgres` (container) | Database backend (`sqlite`, `postgres`, `memory`, or a custom registered backend) |
| `FIRE_STARTER_DB_URI` / `DATABASE_URL` | `sqlite://fire_starter.db` (native) / required for `postgres` | Database connection URI (`*_FILE` variants supported) |
| `PORT` / `FIRE_STARTER_ADDR` | `127.0.0.1:8765` (`0.0.0.0:8765` in container) | Listen address |
| `FIRE_STARTER_ALLOW_LOOPBACK_TARGET` | `false` | Opt-in to schedule loopback-resolving scan targets (dropped by default) |

See [docs/deployment.md](docs/deployment.md) for the full environment-variable table, `*_FILE` secrets, and all deployment topologies.

## CLI flags

| Flag | Description | Env |
|---|---|---|
| **Run modes** | | |
| `-mcp` | Run in Model Context Protocol (MCP) server mode via STDIO | |
| `-replay <db>` | Database URI or local SQLite path to replay stored PoC requests from (no LLM required) | |
| `-healthcheck` | Probe the local `/healthz` endpoint; exit 0 if healthy, 1 otherwise | |
| `-scan-worker` | Internal: run one scan as a worker subprocess (used by the API server) | |
| **Scan configuration** | | |
| `-config <path>` | Path to JSON config file | |
| `-target <ip-or-url>` | Target IP or URL to test | |
| `-provider <name>` | LLM provider (openrouter, local) | |
| `-model <model-id>` | Model ID to use | |
| `-api-key <key>` | API key for the LLM provider (overrides config; `OPENROUTER_API_KEY` is the fallback) | |
| `-base-url <url>` | Custom provider base URL. `/v1` is appended when missing for local/ollama, `/api/v1` for openrouter. Defaults when unset: `http://127.0.0.1:11434/v1` (local), `https://openrouter.ai/api/v1` (openrouter) | |
| `-max-iters <n>` | Maximum model iterations for the entire scan — one shared budget across every target loop and helper sub-agent; the scan runs until every scoped target reaches the reporting phase | |
| `-verbose` | Enable verbose logging | |
| `-efficiency` | Skip low-value targets (default true; disable with `-efficiency=false`) | |
| `-fresh` | Start a clean assessment: clear persisted engagement state (phase, tools, sitemap, findings) for the target before running | |
| `-insecure-tls` | Skip TLS certificate verification (self-signed lab endpoints only) | |
| **Database** | | |
| `-db-backend <name>` | Database backend (sqlite, postgres, memory) | `FIRE_STARTER_DB_BACKEND` |
| `-db-uri <uri>` | Database connection URI or local SQLite path | `FIRE_STARTER_DB_URI` / `DATABASE_URL` |
| **Server** | | |
| `-addr <host:port>` | Listen address | `FIRE_STARTER_ADDR` / `PORT` |
| `-cors-origin <origin>` | Allow cross-origin API requests from this origin (loopback spellings of the same host:port are always allowed) | `FIRE_STARTER_CORS_ORIGIN` |
| `-max-scans <n>` | Maximum concurrent API-driven scans | `FIRE_STARTER_MAX_SCANS` |
| `-reports-dir <dir>` | Optional directory to mirror scan reports on disk | `FIRE_STARTER_REPORTS_DIR` |
| `-log-format <fmt>` | Log format: text or json | `FIRE_STARTER_LOG_FORMAT` |
| **Out-of-band** | | |
| `-oob-host <host[:port]>` | Public host[:port] of this scanner reachable by targets for out-of-band (OOB) callbacks | `FIRE_STARTER_OOB_HOST` |
| `-oob-addr <addr>` | Optional dedicated listen address for the multiplexed OOB callback listener | `FIRE_STARTER_OOB_ADDR` |

### Run modes

- **Server (default)**: `./fire_starter` serves the REST API and embedded Web UI on `-addr` (default `127.0.0.1:8765`). A `-target` flag or configured target auto-starts one scan through the same API path the Web UI uses. The process blocks until Ctrl+C; open the Web UI at `http://127.0.0.1:8765/`. A second instance on the same address fails with a listen error — pick another `-addr`.
- **`-replay` / `-mcp` / `-healthcheck` / `-scan-worker`**: offline replay of stored PoC evidence, MCP-over-STDIO server mode, the container health probe, and the internal per-scan worker subprocess (see the table above).

The database DSN defaults to `sqlite://fire_starter.db` unless `-db-backend` / `-db-uri` or `FIRE_STARTER_DB_BACKEND` / `FIRE_STARTER_DB_URI` say otherwise. Container images bake in `FIRE_STARTER_DB_BACKEND=postgres`; a `postgres` backend without a connection URI fails fast. `-max-scans` (default `2`) caps concurrent API-driven scans.

MCP target scope: without `-config`, only loopback targets are accepted. With `-config`, the allowed set is `ip_whitelist` plus the configured target's resolved IPs.

## Web UI

The workbench has six tabs — **Scans | Logs | Targets | Sitemap | Findings | Report** — with a persistent top bar (elapsed time, target and severity counters, phase badges). `Esc` closes any open modal or clears input focus. The keyboard map:

- `1`–`6` or `Tab` / `Shift+Tab`: switch tabs
- `j` / `k` or `Down` / `Up`: move the selection or scroll the focused pane
- `?`: open the help overlay (`?` toggles it; `q` or `Esc` closes it)
- Any tab: `n` opens the new-scan form, `f` cycles log category filters (`All`, `Tools`, `Chat`, `Errors`), `g` toggles collapsed tool summaries, `m` reveals masked secrets, `r` refreshes the scan list
- Scans: `Enter` / `l` follows the selected scan, `x` stops the selected running scan, `d` deletes the selected finished scan, `/` focuses the filter box
- Sitemap: `Space` / `l` / `Enter` / `→` expands; `h` / `←` collapses or jumps to the parent; `x` cycles status filters (`All`, `No 3xx`, `No 4xx+`); `t` cycles targets; `v` toggles tree / network-map view; `a` toggles scope highlighting; `0` fits the graph
- Findings: `s` cycles finding status filters
- There is no quit key: `q` only closes modals. Stop the server with Ctrl+C.

## Configuration file

Example config:

```json
{
  "target": "http://192.168.1.100",
  "target_domains": [
    "app.example.internal",
    "api.example.internal"
  ],
  "provider": "openrouter",
  "model": "openai/gpt-4o",
  "base_url": "",
  "max_iters": 50,
  "verbose": false,
  "efficiency_mode": true,
  "db_uri": "",
  "tls_skip_verify": false,
  "oob_public_host": "",
  "fresh_run": false,
  "report_path": "",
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
- `max_iterations` is accepted as a legacy alias for `max_iters` when loading JSON.
- If `ip_whitelist` is empty, discovery is not IP-restricted.
- `db_uri`, `tls_skip_verify`, `oob_public_host`, and `fresh_run` mirror the run behaviors described above. An empty `db_uri` resolves via `FIRE_STARTER_DB_URI`, then `DATABASE_URL`, then the default DSN (`sqlite://fire_starter.db`).
- `report_path` sets where the final markdown report is written (default `fire_starter_report.md`). Server-managed scans override it so concurrent scans don't overwrite each other: `<reports-dir>/<scan-id>/report.md` when `-reports-dir` is set, otherwise an ephemeral temp directory. The report always lives in the scan record.

## Runtime outputs

A successful engagement persists:

- the final markdown report — confirmed vulnerabilities, a separate informational findings section, and a redacted knowledge graph dump — in the per-scan record, served at `/api/v1/scans/{id}/report` and mirrored to disk only via `-reports-dir`
- vulnerability lifecycle records, execution logs, per-target engagement state (phase, executed tools, credentials, port/service banners, site map), and executed-payload dedupe in the configured database — SQLite (`fire_starter.db`) by default for the native binary, PostgreSQL in container deployments (schema v2, including the `scans` registry table)
- machine-readable JSON and SARIF exports in the per-scan record, served at `/api/v1/scans/{id}/findings.json` and `/findings.sarif`, when at least one confirmed or informational finding exists. The JSON carries full unredacted PoC evidence. The SARIF export maps critical/high to `error`, medium/low to `warning`, and everything else to `note`.
- `fire_starter_replay.md`: the replay verdict report, written only with `-replay`

Server-driven scans can mirror the report markdown and the JSON/SARIF exports to disk via `-reports-dir`. The default is stateless; `FIRE_STARTER_REPORTS_DIR=none` also disables it.

All run artifacts are written with 0600 permissions.

Module-level proof-of-concept data is carried into vulnerability logging, so technical evidence is retained separately from the final narrative report. The vulnerability lifecycle is tracked as `candidate`, `confirmed`, `disproven`, or `informational`; severity is tracked separately as `critical`, `high`, `medium`, `low`, `informational`, or `unknown`. Only `confirmed` records appear as vulnerabilities in the main section of the final report. `informational` records are always appended in a separate section.

## REST API

The server exposes every capability over REST/SSE on `-addr` (default `127.0.0.1:8765`). There is **no authentication**: the API trusts its network caller, binds loopback by default, and cross-origin browser clients need `-cors-origin` — expose it deliberately (reverse proxy, non-loopback `-addr`). `GET /api/v1/openapi.json` serves the machine-readable OpenAPI 3.1 contract for codegen and interop; the repo root carries the same document as committed files (`openapi.json`, `openapi.yaml`) — regenerate with `go run ./cmd/genopenapi` after contract changes (a lockstep test fails if they drift). Every `/api/*` handler error uses the JSON envelope `{"error": "..."}` (sole exception: the SSE endpoint's non-streaming-writer fallback, unreachable on real servers).

| Method | Path | Purpose |
|---|---|---|
| GET | `/healthz` | Liveness probe |
| GET | `/readyz` | Readiness probe (store ping) |
| POST | `/api/v1/scans` | Create and start a scan |
| GET | `/api/v1/scans` | List scans (newest first) |
| GET | `/api/v1/scans/{id}` | One scan summary |
| POST | `/api/v1/scans/{id}/stop` | Request a running scan to stop |
| DELETE | `/api/v1/scans/{id}` | Delete a terminal scan's registry entry |
| GET | `/api/v1/scans/{id}/report` | Final markdown report |
| GET | `/api/v1/scans/{id}/findings.json` | Machine-readable findings export |
| GET | `/api/v1/scans/{id}/findings.sarif` | SARIF 2.1.0 export |
| GET | `/api/v1/scans/{id}/events` | SSE stream (log/kg replay + live events) |
| GET | `/api/v1/scans/{id}/kg` | Latest knowledge-graph snapshot (byte-identical to the SSE `kg` event) |
| GET | `/api/v1/scans/{id}/logs` | In-memory log ring — empty (`{"logs":[]}`) after a server restart; logs are not persisted |
| GET | `/api/v1/scans/{id}/config` | The scan's effective config, secrets always redacted (`****`) |
| POST | `/api/v1/scans/{id}/steer` | Push operator steering to a running scan (`202`): DB-backed queue the worker polls each iteration; a restarted worker re-reads the full history |
| GET | `/api/v1/scans/{id}/steer` | The scan's steering history, ascending id (always listable — audit trail) |
| GET | `/api/v1/findings` | Store-wide findings; filters `target`, `status`, `severity`, `include_disproven` |
| GET | `/api/v1/targets` | Per-target engagement state, sorted by score (desc) |
| GET | `/api/v1/targets/{domain}/sitemap` | A target's site-map tree + node count |
| GET | `/api/v1/modules` | Executable technique catalog (identifier-sorted, with ATT&CK IDs and input schemas) |
| POST | `/api/v1/modules/{name}/execute` | Execute one technique against a JSON payload (scope-guarded; see below) |
| POST | `/api/v1/module-jobs` | Execute one technique asynchronously: returns `202` + a job to poll (same scope guard; runs detached from the request — a client disconnect never kills it). Jobs are in-memory: after a server restart a GET returns `404`; execution is capped at 600s and shares the sync endpoint's concurrency cap (`429` beyond) |
| GET | `/api/v1/module-jobs` | List module jobs, newest first |
| GET | `/api/v1/module-jobs/{job_id}` | One job snapshot (status `running|success|error|cancelled`, logs) |
| DELETE | `/api/v1/module-jobs/{job_id}` | Cancel a running job (best-effort `202`) or delete a terminal one (`204`) |
| GET | `/api/v1/config/defaults` | The server's default scan configuration |
| GET | `/api/v1/server/info` | Build version, store backend, scan capacity |
| POST | `/api/v1/server/shutdown` | Graceful shutdown request |
| GET | `/api/v1/openapi.json` | This API's OpenAPI 3.1 document |
| GET | `/api/v1/openapi.yaml` | The same contract as YAML (`application/yaml`) |

**Module execution scope.** `POST /api/v1/modules/{name}/execute` is guarded twice: payloads addressing hosts outside the engagement scope are rejected with `403 target out of scope` before execution, and a connect-time dial guard re-checks every resolved outbound connection — the same deny-by-default posture as MCP mode, loopback only by default. Set `FIRE_STARTER_API_SCOPE_IPS` to a comma-separated list of IP literals to replace the loopback-only default with an explicit allow-set (e.g. `FIRE_STARTER_API_SCOPE_IPS=10.0.0.5,192.168.1.1` — add `127.0.0.1` too if loopback targets stay in scope); unparseable entries are dropped, so typos narrow the scope rather than widen it. Concurrent executions are capped (HTTP `429` beyond the cap). A module's own failure is reported as `200 {"status":"error","error":...}` — the outcome is data, mirroring the MCP tool.

## Architecture at a glance

1. `cmd/fire_starter/main.go` parses flags, loads config, opens the store, and serves REST + SSE + the Web UI on `-addr` (default `127.0.0.1:8765`). A `-target` flag or config target auto-starts one scan through the API.
2. `src/server` hosts the scan registry, REST + SSE endpoints, per-scan worker subprocesses (`-scan-worker`), and the OOB callback broker.
3. `src/api` defines the wire DTOs shared by the server and its clients: the embedded Web UI (`src/web`) and any REST/SSE clients.
4. `src/agent/workflow.go` initializes the provider, orchestrates targets, manages session cookie state, restores persisted target state at startup (cleared by `-fresh`), and spawns helper sub-agents for candidate verification.
5. `src/executor` exposes the tool registry and the real executor, driven by the embedded `decisions.json`.
6. `src/modules/core` provides the self-registering module factories mapped to techniques.
7. `src/matrix` aggregates execution results, extracted intelligence, session credentials, and vulnerability evidence into the shared knowledge graph, and defines the `Store` interface with sqlite/postgres/memory backends (schema v2, including the `scans` registry table).
8. `src/scope` enforces the deny-by-default payload/dial guard with a cloud-metadata denylist.
9. `src/web` serves the embedded zero-dependency Web UI at `/`.
10. `src/agent/replay.go` re-executes stored PoC evidence in replay mode; `src/mcp/mcp_server.go` exposes modules and engagement state to MCP clients over STDIO JSON-RPC.

## Module development

To add a new built-in technique:

1. Add the technique metadata to `src/executor/decisions.json`.
2. Implement a module factory in `src/modules/core`.
3. Register it with `RegisterModule(...)` in an `init()` function.
4. Add targeted `_test.go` coverage for the new behavior.

See `docs/building_modules.md` for the full developer workflow.

## Testing

Primary verification command:

```bash
go test ./...
```

Focused suites:

```bash
go test ./src/agent ./src/matrix ./src/modules/...
```

CI also runs `golangci-lint` with Go `1.26.2`.

## Documentation

- `docs/quick_start.md`: user setup and usage guide
- `docs/deployment.md`: local, container, cloud VM, and pluggable DB backend guide
- `docs/test.md`: verification workflow
- `docs/building_modules.md`: module authoring guide
- `docs/agent_data_flow_diagram.md`: orchestration and data flow overview
- `docs/notes.md`: internal code-review notes
- `CONTRIBUTING.md`: contribution expectations
- `SECURITY.md`: vulnerability reporting policy

## License

[MIT License](LICENSE)
