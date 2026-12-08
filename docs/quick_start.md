# Quick Start

Fire Starter runs as a terminal-based autonomous security assessment agent. This guide covers the fastest path from clone to first authorized run.

## 1. Prerequisites

- Go `1.26.2` or newer
- Access to an authorized target
- Credentials for the provider you plan to use:
  - `OPENROUTER_API_KEY`
- Or a local OpenAI-compatible endpoint when using `-provider local`
- For loopback targets (e.g. `-target http://127.0.0.1`), set `FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true` — by design such targets are dropped unless this opt-in is set

## 2. Build

From the repository root:

```bash
go mod tidy
go build -o fire_starter ./cmd/fire_starter
```

## 3. Run a first engagement

### Native Go binary (local TUI + local SQLite)

```bash
FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true ./fire_starter -target http://127.0.0.1
```

This starts the interactive TUI immediately and stores findings and target state in `./fire_starter.db` (no Docker or Postgres required).

### Containerized Server + Web UI + PostgreSQL

```bash
cp .env.example .env
# Set FIRE_STARTER_API_TOKEN and your LLM API key in .env
docker compose up -d --build
# Open http://127.0.0.1:8765/
```

See [deployment.md](deployment.md) for cloud VM HTTPS (`--profile tls`), external managed databases, and custom database backends.

Alternatively, point the TUI at an existing server instead of starting one locally: `./fire_starter -server http://127.0.0.1:8765` (set `FIRE_STARTER_API_TOKEN` when the server requires a bearer token).

Example with explicit provider settings:

```bash
FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true ./fire_starter \
  -target http://127.0.0.1 \
  -provider openrouter \
  -model openai/gpt-4o \
  -max-iters 10 \
  -verbose
```

Example with a local endpoint:

```bash
FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true ./fire_starter \
  -target http://127.0.0.1 \
  -provider local \
  -model llama3.1 \
  -base-url http://127.0.0.1:11434
```

## 4. Use a config file

Create a JSON file and pass it with `-config`:

```json
{
  "target": "http://192.168.1.100",
  "target_domains": ["app.example.internal"],
  "provider": "openrouter",
  "model": "openai/gpt-4o",
  "base_url": "",
  "max_iters": 25,
  "verbose": false,
  "efficiency_mode": true,
  "db_uri": "",
  "tls_skip_verify": false,
  "oob_public_host": "",
  "fresh_run": false,
  "ip_whitelist": ["192.168.1.100"],
  "rules_of_engagement": "Only test systems explicitly authorized by this engagement.",
  "credentials": [
    {
      "username": "admin",
      "password": "admin123"
    }
  ]
}
```

Notes:

- CLI flags override config file values.
- `max_iterations` is still accepted as a backward-compatible alias for `max_iters`.
- `efficiency_mode` defaults to `true` unless you explicitly disable it.

## 5. Important flags

- `-target`: target IP or URL
- `-config`: path to JSON config
- `-provider`: `openrouter` or `local` (`ollama` aliases `local`)
- `-model`: model identifier
- `-base-url`: provider base URL for local or proxy deployments
- `-max-iters`: maximum control-loop iterations
- `-verbose`: debug logging
- `-efficiency=false`: force deeper target completion rules instead of aggressive triage
- `-fresh`: start a clean assessment: clear the target's persisted engagement state (phase, executed tools, sitemap, findings) before running. Default behavior resumes the previous run.
- `-serve`: run the headless REST API + Web UI server (no TUI)
- `-server <url>`: drive a remote fire_starter API server from the TUI (set `FIRE_STARTER_API_TOKEN` when the server requires a bearer token)
- `-insecure-tls`: skip TLS certificate verification (self-signed lab endpoints only)
- `-db-backend` / `-db-uri`: database backend and connection URI or SQLite path (needed for the Postgres path in § 7; native runs default to `sqlite://fire_starter.db`)

Full flag reference: [README § CLI flags](../README.md#cli-flags).

## 6. TUI controls

The workbench has six tabs — Scans, Logs, Targets, Sitemap, Findings, Report — switched with `1`–`6` or `Tab` / `Shift+Tab`. The mouse wheel scrolls the focused pane and clicking the tab bar switches tabs.

- `Up` / `Down` or `k` / `j`: scroll the focused pane or move the selection
- `?`: show the full help overlay (any key or mouse event dismisses it)
- `f`: cycle log category filters (`All`, `Tools`, `Chat`, `Errors`)
- `g`: toggle collapsing tool execution summaries
- Scans: `n` starts a new scan, `Enter` follows it, `x` stops a scan, `d` deletes a scan, `r` refreshes the list, `/` filters the scan list
- Targets: `m` reveals masked credentials in the inspector; `/` filters the target list (`Esc` clears the filter or quits)
- Sitemap: `Space` / `l` / `Enter` expands, `h` collapses or jumps to the parent, `x` cycles status filters (`All`, `No 3xx`, `No 4xx+`), `t` cycles targets
- Findings: `s` cycles finding status filters (`all`, `confirmed`, `candidate`, `informational`, `disproven`)
- `q` or `Ctrl+C`: quit

## 7. What gets written to disk

A completed run produces:

- `fire_starter_report.md`: final markdown report with confirmed vulnerability findings, informational section, and a knowledge graph dump
- findings, execution logs, and vulnerability lifecycle records (`candidate`, `confirmed`, `informational`, `disproven`) persist in the configured database — native runs use `./fire_starter.db` (SQLite, zero setup); container runs use PostgreSQL. `scripts/start-db.sh` is an optional helper for running the native binary against a local Postgres, not a requirement
- `fire_starter_findings.json` and `fire_starter_findings.sarif`: machine-readable exports written when at least one confirmed or informational finding exists
- `fire_starter_replay.md`: replay verdict report written by `-replay`

## 8. Troubleshooting

- **`go.mod requires go >= 1.26.2`**
  - Upgrade your Go toolchain to 1.26.2 or newer.
- **Unsupported provider**
  - Use `openrouter` or `local`; `ollama`-compatible endpoints route through `local`.
- **Target required errors**
  - Ensure either `-target` or `target` in the config file is set.
- **Unexpected early target completion**
  - Disable default triage behavior with `-efficiency=false`.

## 9. Verify the installation

```bash
go test ./...
```
