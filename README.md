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

- Phase-aware autonomous workflow driven by `src/executor/decisions.json` (embedded in the binary)
- Bubble Tea TUI with six tabs — Scans, Logs, Targets, Sitemap, Findings, and Report — plus log category filtering and summary collapsing; the same workbench is served as the embedded Web UI in `-serve` mode
- Session Cookie Jar tracking and bearer token management with auth retry throttling
- Formal vulnerability lifecycle tracking (`candidate`, `confirmed`, `informational`, `disproven`) and separate severity scoring (`critical`, `high`, `medium`, `low`, `informational`, `unknown`)
- Dedicated assessment confidence evaluation (`src/modules/core/assessment_confidence.go`) to prevent false positives
- Modular Go execution layer with self-registering module factories in `src/modules/core`
- Shared knowledge graph that tracks targets, open ports, session credentials, tokens, and vulnerability evidence
- Pluggable persistence (`matrix.Store`): local pure-Go SQLite (`fire_starter.db`) by default when running the native Go binary + TUI, and PostgreSQL by default when running containerized Server (`-serve`) + Web UI (with easy extension for other backends)
- Embedded zero-dependency Web UI served at `/` in `-serve` mode alongside REST/SSE endpoints
- Markdown report output plus machine-readable JSON and SARIF exports stored in the database and optionally mirrored on disk
- Configurable provider support for OpenRouter and local OpenAI-compatible endpoints (`ollama` is accepted as an alias for `local`)
- Optional efficiency mode for aggressively triaging low-value targets

## Safety and scope

Use this project only against systems you own or are explicitly authorized to assess.
The agent performs active security testing and should be run only within approved rules of engagement.

## Install and build

### Prerequisites

- Go `1.26.2` or newer
- Provider credentials for the selected backend:
  - `OPENROUTER_API_KEY` for `-provider openrouter`
- No cloud credential is required when using a local OpenAI-compatible endpoint via `-provider local`
- For loopback targets (e.g. `-target http://127.0.0.1`), set `FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true` — by design such targets are dropped unless this opt-in is set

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

Without the `FIRE_STARTER_ALLOW_LOOPBACK_TARGET` opt-in, loopback-resolving targets are dropped by design (see the prerequisites above).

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

Re-issues stored proof-of-concept requests against live targets without a provider or model and writes `fire_starter_replay.md` with per-finding verdicts (`unchanged`, `changed`, `unreachable`, `no-evidence`). The flag value is the database URI or SQLite file path of the database the scans wrote to — the same forms `-db-uri` accepts. The backend is auto-detected from the value and handed to `matrix.InitDB`. `-replay` is mutually exclusive with `-target`.

### Expose tools to an MCP client

```bash
./fire_starter -mcp -config agent_config.json
```

MCP clients launch the binary and speak JSON-RPC 2.0 over STDIO; target scope is loopback-only unless `-config` widens it (see [CLI flags](#cli-flags)).

## Database & Deployment

Fire Starter uses a pluggable database layer (`matrix.Store`) with two default operating modes:

- **Native Go binary (local CLI / TUI)**: defaults to a local pure-Go SQLite file (`sqlite://fire_starter.db`) with zero external setup—just build and run `./fire_starter`.
- **Containerized Server + Web UI (`Containerfile` / `compose.yaml`)**: defaults to `-serve -addr 0.0.0.0:8765` with PostgreSQL (`FIRE_STARTER_DB_BACKEND=postgres`).

### Quick container stack (local or cloud VM)

```bash
cp .env.example .env
# Set FIRE_STARTER_API_TOKEN and your LLM provider key in .env
docker compose up -d --build
# Open http://127.0.0.1:8765/
```

Prefer not to build? CI publishes a prebuilt multi-arch image to `ghcr.io/damicoac/fire_starter` — run it directly or set `FIRE_STARTER_IMAGE=ghcr.io/damicoac/fire_starter:main` in `.env` (see [docs/deployment.md](docs/deployment.md)).

For HTTPS on any cloud VM (`--profile tls`), external managed databases (`compose.external-db.yaml`), local Ollama (`--profile local-llm`), security hardening, and adding custom database backends, see [docs/deployment.md](docs/deployment.md).

| Variable | Default | Purpose |
|---|---|---|
| `FIRE_STARTER_DB_BACKEND` | `sqlite` (native) / `postgres` (container) | Database backend (`sqlite`, `postgres`, `memory`, or custom registered backend) |
| `FIRE_STARTER_DB_URI` / `DATABASE_URL` | `sqlite://fire_starter.db` (native) / required for `postgres` | Database connection URI (`*_FILE` variants supported) |
| `FIRE_STARTER_API_TOKEN` | _(empty)_ | Bearer token required on non-loopback `-serve` binds (`*_FILE` supported) |
| `FIRE_STARTER_ALLOW_UNAUTHENTICATED` | `false` | Opt-out for non-loopback `-serve` behind an authenticating proxy/VPN |
| `PORT` / `FIRE_STARTER_ADDR` | `127.0.0.1:8765` (`0.0.0.0:8765` in container) | Listen address for `-serve` |
| `FIRE_STARTER_ALLOW_LOOPBACK_TARGET` | `false` | Opt-in to schedule loopback-resolving scan targets (dropped by default) |

See [docs/deployment.md](docs/deployment.md) for the complete environment-variable table, secrets via `*_FILE`, and all deployment topologies.

## CLI flags

| Flag | Description | Env |
|---|---|---|
| **Run modes** | | |
| `-serve` | run the headless REST API + Web UI server (no TUI) | |
| `-server <url>` | drive a remote fire_starter API server from the TUI, e.g. `http://127.0.0.1:8765` | |
| `-mcp` | Run in Model Context Protocol (MCP) server mode via STDIO | |
| `-replay <db>` | Database URI or local SQLite path to replay stored PoC requests from (no LLM required) | |
| `-healthcheck` | probe the local `-serve` `/healthz` endpoint and exit 0 if healthy, 1 otherwise | |
| `-scan-worker` | internal: run one scan as a worker subprocess (used by the API server) | |
| **Scan configuration** | | |
| `-config <path>` | Path to JSON config file | |
| `-target <ip-or-url>` | Target IP or URL to test | |
| `-provider <name>` | LLM provider (openrouter, local) | |
| `-model <model-id>` | Model ID to use | |
| `-base-url <url>` | Custom provider base URL; `/v1` (local/ollama) or `/api/v1` (openrouter) is appended when missing, and the provider default (`http://127.0.0.1:11434/v1` local, `https://openrouter.ai/api/v1` openrouter) applies when unset | |
| `-max-iters <n>` | Maximum execution loop iterations | |
| `-verbose` | Enable verbose logging | |
| `-efficiency` | Enable efficiency mode to skip low value targets (default true, use `-efficiency=false` to disable) | |
| `-fresh` | start a clean assessment: clear persisted engagement state (phase, tools, sitemap, findings) for the target before running | |
| `-insecure-tls` | Skip TLS certificate verification (for self-signed lab endpoints only) | |
| **Database** | | |
| `-db-backend <name>` | Database backend (sqlite, postgres, memory) | `FIRE_STARTER_DB_BACKEND` |
| `-db-uri <uri>` | Database connection URI or local SQLite path | `FIRE_STARTER_DB_URI` / `DATABASE_URL` |
| **Server & auth** | | |
| `-addr <host:port>` | listen address for `-serve` | `FIRE_STARTER_ADDR` / `PORT` |
| `-api-token <token>` | API bearer token required for non-loopback binds | `FIRE_STARTER_API_TOKEN` / `FIRE_STARTER_API_TOKEN_FILE` |
| `-allow-unauthenticated` | allow non-loopback `-serve` without an API token (use only behind an authenticating proxy/VPN) | `FIRE_STARTER_ALLOW_UNAUTHENTICATED` |
| `-cors-origin <origin>` | Allow cross-origin API requests from this origin | `FIRE_STARTER_CORS_ORIGIN` |
| `-max-scans <n>` | maximum concurrent API-driven scans | `FIRE_STARTER_MAX_SCANS` |
| `-reports-dir <dir>` | optional directory to mirror scan reports on disk in `-serve` mode | `FIRE_STARTER_REPORTS_DIR` |
| `-log-format <fmt>` | log format: text or json | `FIRE_STARTER_LOG_FORMAT` |
| **Out-of-band** | | |
| `-oob-host <host[:port]>` | Public host[:port] of this scanner reachable by targets for out-of-band (OOB) callbacks | `FIRE_STARTER_OOB_HOST` |
| `-oob-addr <addr>` | Optional dedicated listen address for the multiplexed OOB callback listener in `-serve` mode | `FIRE_STARTER_OOB_ADDR` |

### Run modes

- **Embedded (default)**: `./fire_starter` starts an embedded REST+SSE API server on `127.0.0.1:0` and runs the Bubble Tea TUI as its HTTP/SSE client; `-target` (or the configured target) auto-starts one scan through the same API path.
- **`-serve`**: headless REST API + embedded Web UI on `-addr` (default `127.0.0.1:8765`), fronted by the built-in Web UI at `/`.
- **`-server <url>`**: drive a remote fire_starter API server from the TUI; set `FIRE_STARTER_API_TOKEN` if the server requires a bearer token.
- **`-replay` / `-mcp` / `-healthcheck`**: offline replay of stored PoC evidence, MCP-over-STDIO server mode, and the container health probe (see the table above).

The database DSN defaults to `sqlite://fire_starter.db` in both embedded and `-serve` modes unless `-db-backend` / `-db-uri` or `FIRE_STARTER_DB_BACKEND` / `FIRE_STARTER_DB_URI` say otherwise; container images bake in `FIRE_STARTER_DB_BACKEND=postgres`, and a `postgres` backend without a connection URI fails fast. `-max-scans` (default `2`) caps concurrent API-driven scans. MCP target scope: without `-config` only loopback targets are accepted; with `-config` the allowed set is `ip_whitelist` plus the configured target's resolved IPs.

## TUI navigation

The workbench has six full-screen tabs — **Scans | Logs | Targets | Sitemap | Findings | Report** — with a persistent top bar (elapsed time, target and severity counters, phase badges) and one consistent keymap. The mouse wheel scrolls the focused pane and clicking the tab bar switches tabs.

- `1`–`6` or `Tab` / `Shift+Tab`: switch tabs
- `Up` / `Down` or `k` / `j`: scroll the focused pane or move the selection
- Scans: `n` opens the new-scan form, `x` stops the selected running scan, `d` deletes the selected finished scan, `r` refreshes the scan list, `/` filters the scan list, `Enter` opens the selected scan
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
- `max_iterations` is still accepted as a legacy alias for `max_iters` when loading JSON.
- If `ip_whitelist` is empty, discovery is not IP-restricted.
- `db_uri`, `tls_skip_verify`, `oob_public_host`, and `fresh_run` are the config-file counterparts of the run behaviors above; explicit flags override config values. Empty `db_uri` resolves via `FIRE_STARTER_DB_URI`, then `DATABASE_URL`, then the default DSN (`sqlite://fire_starter.db`).
- `report_path` sets where the final markdown report is written (default `fire_starter_report.md`); server-managed scans override it to `reports/<scan-id>/report.md` so concurrent scans don't overwrite each other.

## Runtime outputs

When an engagement runs successfully, Fire Starter writes:

- `fire_starter_report.md`: final markdown report — confirmed vulnerabilities, a separate informational findings section, and a redacted knowledge graph dump
- vulnerability lifecycle records, execution logs, per-target engagement state (phase, executed tools, credentials, port/service banners, site map), and executed-payload dedupe are persisted in the configured database — SQLite (`fire_starter.db`) by default for the native binary, PostgreSQL in container deployments (schema v2, including the `scans` registry table)
- `fire_starter_findings.json` and `fire_starter_findings.sarif`: machine-readable exports written when at least one confirmed or informational finding exists; the JSON includes full unredacted PoC evidence, the SARIF maps critical/high → `error`, medium/low → `warning`, else `note`
- `fire_starter_replay.md`: replay-mode verdict report (only with `-replay`)

Server-driven scans store the report markdown and JSON/SARIF exports in the scan record (served at `/api/v1/scans/{id}/report`, `/findings.json`, and `/findings.sarif`) and can additionally mirror them to disk via `-reports-dir` (default `reports` in TUI mode, stateless in `-serve`, `none` disables).

All run artifacts are written with 0600 permissions.

Confirmed module-level proof-of-concept data is carried into vulnerability logging so technical evidence can be retained separately from the final narrative report. Vulnerability lifecycle is tracked as `candidate`, `confirmed`, `disproven`, or `informational`, with severity tracked separately as `critical`, `high`, `medium`, `low`, `informational`, or `unknown`; only `confirmed` records are treated as vulnerabilities in the main section of the final report, while `informational` records are always appended in a separate section.

## Architecture at a glance

1. `cmd/fire_starter/main.go` parses flags, loads config, opens the store, and starts the API server — embedded on `127.0.0.1:0` by default, or headless via `-serve`; the TUI runs as the server's HTTP/SSE client, and `-target`/config targets auto-start one scan through the API.
2. `src/server` hosts the scan registry, REST + SSE endpoints, per-scan worker subprocesses (`-scan-worker`), and the OOB callback broker.
3. `src/api` defines the wire DTOs shared between the server and its clients (TUI, Web UI).
4. `src/agent/workflow.go` initializes the provider, orchestrates targets, manages session cookie state, restores persisted target state at startup (cleared by `-fresh`), and spawns helper sub-agents for candidate verification.
5. `src/executor` exposes the tool registry and real executor, driven by the embedded `decisions.json`.
6. `src/modules/core` provides the self-registering module factories mapped to techniques.
7. `src/matrix` aggregates execution results, extracted intelligence, session credentials, and vulnerability evidence into the shared knowledge graph, and defines the `Store` interface with sqlite/postgres/memory backends (schema v2, including the `scans` registry table).
8. `src/scope` enforces the deny-by-default payload/dial guard with a cloud-metadata denylist.
9. `src/web` serves the embedded zero-dependency Web UI at `/` in `-serve` mode.
10. `src/tui` is the Bubble Tea terminal client of the API server.
11. `src/agent/replay.go` re-executes stored PoC evidence in replay mode; `src/mcp/mcp_server.go` exposes modules and engagement state to MCP clients over STDIO JSON-RPC.

## Module development

To add a new built-in technique:

1. Add the technique metadata to `src/executor/decisions.json`.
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
- `docs/deployment.md`: local, container, cloud-agnostic VM, and pluggable DB backend guide
- `docs/test.md`: verification workflow
- `docs/building_modules.md`: module authoring guide
- `docs/agent_data_flow_diagram.md`: orchestration and data flow overview
- `docs/notes.md`: internal code-review notes
- `CONTRIBUTING.md`: contribution expectations
- `SECURITY.md`: vulnerability reporting policy

## License

[MIT License](LICENSE)
