# Quick Start

Fire Starter is a self-hosted web application that wraps an autonomous security assessment agent. This guide is the fastest path from a fresh clone to a first authorized run.

## 1. Prerequisites

- Go `1.26.2` or newer
- Access to an authorized target
- Credentials for the provider you plan to use:
  - `OPENROUTER_API_KEY`
- Or a local OpenAI-compatible endpoint when using `-provider local`
- Loopback targets (e.g. `-target http://127.0.0.1`) are dropped unless `FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true` is set

## 2. Build

From the repository root:

```bash
go mod tidy
go build -o fire_starter ./cmd/fire_starter
```

## 3. Run a first engagement

### Native Go binary (local Web UI + local SQLite)

```bash
FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true ./fire_starter -target http://127.0.0.1
```

This starts the REST API and the embedded Web UI on `http://127.0.0.1:8765/` (override with `-addr`) and auto-starts one scan, because `-target` names one. The process blocks until Ctrl+C. Open the URL in a browser. Findings and target state are stored in `./fire_starter.db`; no Docker or Postgres required.

### Containerized Server + Web UI + PostgreSQL

```bash
cp .env.example .env
# Set your LLM API key in .env
docker compose up -d --build
# Open http://127.0.0.1:8765/
```

See [deployment.md](deployment.md) for cloud VM HTTPS (`--profile tls`), external managed databases, and custom database backends.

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
- `max_iterations` is accepted as a legacy alias for `max_iters`.
- `efficiency_mode` defaults to `true` unless you explicitly disable it.

## 5. Important flags

- `-target`: target IP or URL
- `-config`: path to JSON config
- `-provider`: `openrouter` or `local` (`ollama` aliases `local`)
- `-model`: model identifier
- `-base-url`: provider base URL for local or proxy deployments
- `-max-iters`: maximum model iterations for the entire scan — one shared budget across every target loop and helper sub-agent; the scan runs until every scoped target reaches the reporting phase
- `-verbose`: debug logging
- `-efficiency=false`: force deeper target completion rules instead of early triage
- `-fresh`: start a clean assessment — clear the target's persisted engagement state (phase, executed tools, sitemap, findings) before running. The default is to resume the previous run.
- `-insecure-tls`: skip TLS certificate verification (self-signed lab endpoints only)
- `-db-backend` / `-db-uri`: database backend and connection URI or SQLite path (needed for the Postgres path in § 7; native runs default to `sqlite://fire_starter.db`)

Full flag reference: [README § CLI flags](../README.md#cli-flags).

## 6. Web UI controls

The workbench has six tabs — Scans, Logs, Targets, Sitemap, Findings, Report — switched with `1`–`6` or `Tab` / `Shift+Tab`. You can also switch tabs by clicking the tab bar.

- `j` / `k` or `Down` / `Up`: move the selection or scroll the focused pane
- `?`: show the help overlay (`?` toggles it; `q` or `Esc` closes it)
- Any tab: `n` opens the new-scan form, `f` cycles log category filters (`All`, `Tools`, `Chat`, `Errors`), `g` toggles collapsed tool summaries, `m` reveals masked credentials, `r` refreshes the scan list
- Scans: `Enter` / `l` follow the selected scan, `x` stops a scan, `d` deletes a scan, `/` focuses the scan filter box
- Targets: `/` focuses the target filter box (`Esc` clears it)
- Sitemap: `Space` / `l` / `Enter` / `→` expands; `h` / `←` collapses or jumps to the parent; `x` cycles status filters (`All`, `No 3xx`, `No 4xx+`); `t` cycles targets; `v` toggles tree / network-map view; `a` toggles scope highlighting; `0` fits the graph
- Findings: `s` cycles finding status filters (`all`, `confirmed`, `candidate`, `informational`, `disproven`)
- There is no quit key: `q` only closes modals. Stop the server with Ctrl+C.

## 7. What gets written where

A completed run produces:

- the final markdown report (confirmed findings, informational section, knowledge graph dump) plus JSON/SARIF exports, stored in the per-scan record in the configured database. View and download them in the Web UI. They are mirrored to disk only when `-reports-dir` / `FIRE_STARTER_REPORTS_DIR` is set; `FIRE_STARTER_REPORTS_DIR=none` also disables mirroring.
- findings, execution logs, and vulnerability lifecycle records (`candidate`, `confirmed`, `informational`, `disproven`) in the configured database. Native runs use `./fire_starter.db` (SQLite, zero setup); container runs use PostgreSQL. `scripts/start-db.sh` is an optional helper for running the native binary against a local Postgres — it is not required.
- `fire_starter_replay.md`: the replay verdict report written by `-replay`

## 8. Troubleshooting

- **`go.mod requires go >= 1.26.2`**
  - Upgrade your Go toolchain to 1.26.2 or newer.
- **Unsupported provider**
  - Use `openrouter` or `local`; `ollama`-compatible endpoints route through `local`.
- **Target required errors**
  - Ensure either `-target` or `target` in the config file is set.
- **Unexpected early target completion**
  - Disable the default triage behavior with `-efficiency=false`.

## 9. Verify the installation

```bash
go test ./...
```
