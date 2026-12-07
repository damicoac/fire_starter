# Quick Start

Fire Starter runs as a terminal-based autonomous security assessment agent. This guide covers the fastest path from clone to first authorized run.

## 1. Prerequisites

- Go `1.26.2` or newer
- Access to an authorized target
- Credentials for the provider you plan to use:
  - `OPENAI_API_KEY`
  - `ANTHROPIC_API_KEY`
  - `GEMINI_API_KEY`
- Or a local OpenAI-compatible endpoint when using `-provider local`

## 2. Build

From the repository root:

```bash
go mod tidy
go build -o fire_starter ./cmd/fire_starter
```

## 3. Run a first engagement

```bash
./fire_starter -target http://127.0.0.1
```

Example with explicit provider settings:

```bash
./fire_starter \
  -target http://127.0.0.1 \
  -provider openai \
  -model gpt-4o \
  -max-iters 10 \
  -verbose
```

Example with a local endpoint:

```bash
./fire_starter \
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
  "provider": "openai",
  "model": "gpt-4o",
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
- `-provider`: `openai`, `anthropic`, `gemini`, or `local` (`ollama` aliases `local`)
- `-model`: model identifier
- `-base-url`: provider base URL for local or proxy deployments
- `-max-iters`: maximum control-loop iterations
- `-verbose`: debug logging
- `-efficiency=false`: force deeper target completion rules instead of aggressive triage
- `-insecure-tls`: skip TLS certificate verification (for self-signed lab endpoints only)
- `-oob-host <host[:port]>`: public host of this scanner reachable by targets for out-of-band (OOB) callbacks. Defaults to loopback-safe behavior; required for blind SSRF/SSTI/XXE testing against remote targets. Can also be set via `oob_public_host` in the config file.
- `-fresh`: start a clean assessment: clear the target's persisted engagement state (phase, executed tools, sitemap, findings) before running. Default behavior resumes the previous run.
- `-replay <db-path>`: replay stored finding evidence against live targets and write `fire_starter_replay.md` (verdicts: unchanged/changed/unreachable/no-evidence). Requires no provider or model; mutually exclusive with `-target`.
- `-mcp`: run as a Model Context Protocol (MCP) server over STDIO instead of the TUI, exposing the knowledge graph, sitemap, vulnerabilities, target state, and module execution as MCP tools (`tools/list`, `tools/call`; newline-delimited JSON-RPC 2.0). Without `-config` only loopback targets are accepted; with `-config` the allowed set is `ip_whitelist` plus the configured target's resolved IPs.

## 6. TUI controls

The workbench has five tabs — Logs, Targets, Sitemap, Findings, Report — switched with `1`–`5` or `Tab` / `Shift+Tab`. The mouse wheel scrolls the focused pane and clicking the tab bar switches tabs.

- `Up` / `Down` or `k` / `j`: scroll the focused pane or move the selection
- `?`: show the full help overlay (any key or mouse event dismisses it)
- `f`: cycle log category filters (`All`, `Tools`, `Chat`, `Errors`)
- `g`: toggle collapsing tool execution summaries
- Targets: `m` reveals masked credentials in the inspector; `/` filters the target list (`Esc` clears the filter or quits)
- Sitemap: `Space` / `l` / `Enter` expands, `h` collapses or jumps to the parent, `x` cycles status filters (`All`, `No 3xx`, `No 4xx+`), `t` cycles targets
- Findings: `s` cycles finding status filters (`all`, `confirmed`, `candidate`, `informational`, `disproven`)
- `q` or `Ctrl+C`: quit

## 7. What gets written to disk

A completed run produces:

- `fire_starter_report.md`: final markdown report with confirmed vulnerability findings, informational section, and a knowledge graph dump
- findings, execution logs, and vulnerability lifecycle records (`candidate`, `confirmed`, `informational`, `disproven`) go to the configured PostgreSQL database, not a local file — start it with `scripts/start-db.sh start`
- `fire_starter_findings.json` and `fire_starter_findings.sarif`: machine-readable exports written when at least one resolved finding exists
- `fire_starter_replay.md`: replay verdict report written by `-replay`

## 8. Troubleshooting

- **`go.mod requires go >= 1.26.2`**
  - Upgrade your Go toolchain to 1.26.2 or newer.
- **Unsupported provider**
  - Use one of `openai`, `anthropic`, `gemini`, `local`, or `ollama`-compatible local routing through `local`.
- **Target required errors**
  - Ensure either `-target` or `target` in the config file is set.
- **Unexpected early target completion**
  - Disable default triage behavior with `-efficiency=false`.

## 9. Verify the installation

```bash
go test ./...
```
