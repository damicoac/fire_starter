# Deployment Guide

Fire Starter supports two first-class operating modes from the exact same pure-Go (`CGO_ENABLED=0`) binary:

| Mode | Default UI | Default Database | Best For |
|---|---|---|---|
| **Native Go binary** (`./fire_starter`) | Bubble Tea TUI | Local SQLite (`sqlite://fire_starter.db`) | Fast local assessments with zero external dependencies |
| **Container** (`Containerfile` / `compose.yaml`) | Headless REST/SSE API + Embedded Web UI | PostgreSQL (`FIRE_STARTER_DB_BACKEND=postgres`) | Local container stacks and cloud-agnostic VM / container hosts |

---

## 1. Local Deployment (Native Go Binary — TUI + Local SQLite)

No Docker or PostgreSQL setup is required:

```bash
make build          # or: CGO_ENABLED=0 go build -o fire_starter ./cmd/fire_starter
./fire_starter -target http://127.0.0.1
```

- State, findings, target history, and scan records are stored automatically in `./fire_starter.db` (pure-Go SQLite with WAL mode and `0600` file permissions).
- Override the local SQLite path or switch backends at any time:
  ```bash
  ./fire_starter -db-uri sqlite:///path/to/engagement.db -target http://127.0.0.1
  ./fire_starter -db-uri postgres://user:pass@localhost:5432/fire_starter?sslmode=disable
  ```
- Drive a remote containerized server from the local TUI:
  ```bash
  FIRE_STARTER_API_TOKEN=<token> ./fire_starter -server https://scanner.example.com
  ```

---

## 2. Containerized Deployment (Server + Web UI + PostgreSQL)

The container image ([Containerfile](../Containerfile)) runs as a non-root user (`10001:10001`), is compatible with read-only root filesystems, bakes in `FIRE_STARTER_DB_BACKEND=postgres`, and defaults to `-serve -addr 0.0.0.0:8765`.

### 2.1 Local Container Stack (Docker Compose or Podman Compose)

```bash
cp .env.example .env
# Edit .env: set FIRE_STARTER_API_TOKEN (e.g. `openssl rand -hex 32`) and your LLM API key
docker compose up -d --build
```

Open the Web UI at `http://127.0.0.1:8765/` and enter your API token in **⚙ Server** when prompted.

- Health probe: `GET /healthz`
- Readiness probe (verifies database connectivity): `GET /readyz`
- Report & export downloads (served directly from the database):
  - `GET /api/v1/scans/{id}/report`
  - `GET /api/v1/scans/{id}/findings.json`
  - `GET /api/v1/scans/{id}/findings.sarif`

### 2.2 Prebuilt Image (CI)

Merges to `main` and `v*` tag pushes that change non-doc files (`docs/**`, `website/**`, and `**.md` paths are ignored) build a multi-arch (linux/amd64 + linux/arm64) image and push it to `ghcr.io/damicoac/fire_starter` ([.github/workflows/container.yml](../.github/workflows/container.yml); pull requests build without pushing). Tags follow the git ref: `main`, `v1.2.3`, `v1.2`, `sha-<sha>`.

Run the prebuilt image instead of `--build`:

```bash
docker run -d --name fire-starter \
  -p 127.0.0.1:8765:8765 \
  -e FIRE_STARTER_DB_BACKEND=postgres \
  -e FIRE_STARTER_DB_URI='postgres://user:pass@db.example.com:5432/fire_starter?sslmode=require' \
  -e FIRE_STARTER_API_TOKEN="$(openssl rand -hex 32)" \
  ghcr.io/damicoac/fire_starter:main
```

To use it with the Compose stack, set `FIRE_STARTER_IMAGE=ghcr.io/damicoac/fire_starter:main` in `.env`, then `docker compose pull fire_starter && docker compose up -d` (skip `--build`).

### 2.3 Single Container via `deploy-container.sh`

One command to build and run a single containerized server ([deploy-container.sh](../deploy-container.sh)):

```bash
./deploy-container.sh                       # serves http://127.0.0.1:8765
./deploy-container.sh --port 9000 --token "$TOKEN" [--allow-unauthenticated] [--no-rebuild] [-- <extra binary args>]
```

- Auto-detects Docker, Podman, or Apple `container` as the runtime (override with `CONTAINER_BIN`).
- Generates an ephemeral API token with `openssl rand -hex 32` when neither `--token` nor `FIRE_STARTER_API_TOKEN` is set (unless `--allow-unauthenticated`).
- Unless `FIRE_STARTER_DB_URI` is set, starts the shared local Postgres via `scripts/start-db.sh` and points the app at it; otherwise passes the given URI through.
- Publishes `127.0.0.1:$PORT` → container port `8765` and gates startup on `/readyz` (HTTP server up + database reachable).

### 2.4 Cloud VM / VPS Deployment (Cloud-Agnostic, Automatic HTTPS)

Deploy the exact same Compose stack on any Linux VM (AWS EC2, GCP Compute Engine, Azure VM, DigitalOcean, Hetzner, Linode, or on-prem) with Caddy handling automatic Let's Encrypt TLS:

```bash
cp .env.example .env
# Set FIRE_STARTER_DOMAIN=scanner.example.com
# Set FIRE_STARTER_OOB_HOST=scanner.example.com
# Set FIRE_STARTER_API_TOKEN=$(openssl rand -hex 32)
# Set POSTGRES_PASSWORD and OPENROUTER_API_KEY

docker compose --profile tls up -d
```

Caddy ([deploy/Caddyfile](../deploy/Caddyfile)) is a single catch-all `reverse_proxy fire_starter:8765` for the whole site — no per-route matching, so `/` and `/oob/{id}` are proxied identically — with `flush_interval -1` disabling response buffering so SSE scan streams flush immediately.

### 2.5 Bring Your Own External Managed Database

To connect the containerized app to any external PostgreSQL (or other configured backend) without running the bundled `postgres` container:

```bash
# Set FIRE_STARTER_DB_URI=postgres://user:pass@db.example.com:5432/fire_starter?sslmode=require in .env
docker compose -f compose.yaml -f compose.external-db.yaml up -d
# Or with automatic HTTPS:
docker compose -f compose.yaml -f compose.external-db.yaml --profile tls up -d
```

### 2.6 Local Offline LLM Profile (Ollama)

```bash
docker compose --profile local-llm up -d
# Pull a model inside the ollama container, then select provider=local, base_url=http://ollama:11434
# Scanning a loopback target? Set FIRE_STARTER_ALLOW_LOOPBACK_TARGET=true
```

### 2.7 Make Targets

[Makefile](../Makefile) shortcuts (`CONTAINER_BIN ?= docker` selects the container runtime and `COMPOSE ?= $(CONTAINER_BIN) compose` follows it — set `CONTAINER_BIN=podman` to switch both, matching `deploy-container.sh` and `scripts/start-db.sh`):

- Native: `make build`, `make run`, `make test`, `make vet`, `make clean`
- Containers: `make build-image`, `make up`, `make up-tls`, `make up-external-db`, `make down`, `make logs`. Note: `make build-image` works with Apple `container` (`build -f`/`-t` are supported), but the Compose targets additionally need the optional `container-compose` plugin — [`./deploy-container.sh`](#23-single-container-via-deploy-containersh) runs without it.

### 2.8 API Surface & Authentication

| Method & Path | Purpose |
|---|---|
| `POST /api/v1/scans` | Start a scan → `201`; `409` when a scan for the same host-scope target is already running; `503` at the `-max-scans` concurrency cap |
| `GET /api/v1/scans` | List scans |
| `GET /api/v1/scans/{id}` | Scan summary/status |
| `DELETE /api/v1/scans/{id}` | Delete a scan |
| `POST /api/v1/scans/{id}/stop` | Stop a running scan |
| `GET /api/v1/scans/{id}/events` | Live SSE event stream |
| `GET /api/v1/scans/{id}/report` | Report markdown |
| `GET /api/v1/scans/{id}/findings.json`, `GET /api/v1/scans/{id}/findings.sarif` | Finding exports |
| `GET /healthz`, `GET /readyz` | Liveness / readiness (readiness checks DB connectivity) |
| any verb on `/oob/{id}` | Out-of-band callback sink — any HTTP verb counts as callback evidence (when the OOB broker is enabled) |
| `GET /` | Embedded Web UI |

Auth scope: the bearer token guards `/api/` paths only — `/`, `/healthz`, `/readyz`, and `/oob/{id}` stay publicly readable so browsers can load the Web UI and prompt for the token on the first `401` (`WWW-Authenticate: Bearer`). Non-loopback binds refuse to start without `-api-token` / `FIRE_STARTER_API_TOKEN` or an explicit `-allow-unauthenticated` opt-out.

---

## 3. Pluggable Database Layer

All persistence goes through the `matrix.Store` interface ([src/matrix/store.go](../src/matrix/store.go)) registered in [src/matrix/store_registry.go](../src/matrix/store_registry.go).

### Built-in Backends

| Backend | Scheme / Value | Notes |
|---|---|---|
| `sqlite` | `sqlite://path.db`, `file:...`, or bare path | Pure-Go `modernc.org/sqlite` (WAL mode, `0600` perms). Default for native Go binary. |
| `postgres` | `postgres://...`, `postgresql://...`, or keyword DSN | Pure-Go `lib/pq` with advisory-locked migrations. Default for containers. |
| `memory` | `memory://` | Ephemeral in-memory store for tests and dry runs. |

### Backend Selection Precedence

`DetectBackend` ([src/matrix/store_registry.go](../src/matrix/store_registry.go)) resolves the backend for a DSN in this order:

1. **DSN scheme** — `postgres://` / `postgresql://` → postgres; `sqlite://` / `sqlite3://` / `file:` → sqlite; `memory://` → memory; `mysql://` → mysql.
2. **Bare file path** — an unambiguous local `.db` / `.sqlite` / `.sqlite3` path → sqlite, even when the container default `FIRE_STARTER_DB_BACKEND=postgres` is set.
3. **`FIRE_STARTER_DB_BACKEND`** — explicit selector for scheme-less DSNs.
4. **Structural default** — libpq `key=value` DSNs (`host=`, `dbname=`, `sslmode=`, …) → postgres; anything else, including an empty DSN, → sqlite.

### Persistence Semantics (schema v2)

Schema v2 adds a `scans` registry table, so scan history survives server restarts. On boot the server marks any previously-running scans as stopped (`server restarted`) and hydrates the most recent 50 terminal scans from the store; the in-memory registry keeps at most those 50 terminal entries (pruned oldest-first — stored report artifacts are not deleted).

### Adding Another Backend (e.g. MySQL / MariaDB / CockroachDB / DynamoDB)

1. Implement `matrix.Store` in a new file under `src/matrix/` (e.g. `store_mysql.go`).
2. Register the opener and pinger in `init()`:
   ```go
   func init() {
       RegisterStore("mysql", openMySQLStore, pingMySQLStore)
   }
   ```
3. Add the backend to `TestStoreContractSuite` in [src/matrix/store_contract_test.go](../src/matrix/store_contract_test.go) to verify full behavioral parity.
4. Select it at runtime via `FIRE_STARTER_DB_BACKEND=mysql` and `FIRE_STARTER_DB_URI=mysql://...`.

### Local Development Postgres (`scripts/start-db.sh`)

Optional helper for running the native binary against PostgreSQL without Compose: `scripts/start-db.sh {start|stop|restart|status|logs}` launches a persistent `postgres:16-alpine` container on `127.0.0.1:5433` with data under `~/fire_starter_postgres` (override via `FIRE_STARTER_PG_DATA` / `FIRE_STARTER_PG_PORT`). It only ensures the server and database exist — the binary applies its own schema migrations at startup. [deploy-container.sh](../deploy-container.sh) reuses the same script when no `FIRE_STARTER_DB_URI` is set. Further environment tunables, read at the top of the script and shared with `deploy-container.sh`: `PG_CONTAINER_NAME`, `PG_IMAGE`, `DB_NAME`, `DB_USER`, and `DB_PASS` / `FIRE_STARTER_PG_PASSWORD`.

```bash
scripts/start-db.sh start
./fire_starter -db-uri "postgres://postgres:fire_starter@127.0.0.1:5433/fire_starter?sslmode=disable" -target http://127.0.0.1
```

---

## 4. Environment Variables & Secrets

Secret-bearing variables also support the Docker/container `*_FILE` convention (e.g. `FIRE_STARTER_API_TOKEN_FILE`, `FIRE_STARTER_DB_URI_FILE`, `DATABASE_URL_FILE`).

| Variable | Default | Purpose |
|---|---|---|
| `FIRE_STARTER_ADDR` / `PORT` | `127.0.0.1:8765` (`0.0.0.0:8765` in container) | Listen address for `-serve` (`PORT` binds `0.0.0.0:$PORT`) |
| `FIRE_STARTER_BIND_HOST` / `FIRE_STARTER_PORT` | `127.0.0.1` / `8765` | Compose publish address — maps `${FIRE_STARTER_BIND_HOST}:${FIRE_STARTER_PORT}` on the host to the container's `8765` ([compose.yaml](../compose.yaml)) |
| `FIRE_STARTER_DB_BACKEND` | `sqlite` natively / `postgres` in container | Explicit backend selector (`sqlite`, `postgres`, `memory`, …) |
| `FIRE_STARTER_DB_URI` / `DATABASE_URL` | `sqlite://fire_starter.db` natively / required for `postgres` | Database connection URI (`*_FILE` supported) |
| `FIRE_STARTER_DB_WAIT_SECONDS` | `15` for remote DBs / `0` for SQLite and `memory` | Startup wait/retry window for DB availability — forwarded by Compose; raise it when `compose.external-db.yaml` points at a slow remote database |
| `FIRE_STARTER_API_TOKEN` | _(empty)_ | Bearer token required on non-loopback binds (`*_FILE` supported) |
| `FIRE_STARTER_ALLOW_UNAUTHENTICATED` | `false` | Opt-out for non-loopback binds behind an authenticating proxy/VPN |
| `FIRE_STARTER_MAX_SCANS` | `2` | Maximum concurrent scans |
| `FIRE_STARTER_CORS_ORIGIN` | _(empty)_ | Opt-in `Access-Control-Allow-Origin` |
| `FIRE_STARTER_OOB_HOST` | _(empty)_ | Public host[:port] for blind OOB callbacks (`/oob/{id}`) |
| `FIRE_STARTER_OOB_ADDR` | _(empty)_ | Optional dedicated listen address for OOB callbacks (e.g. `0.0.0.0:9090`) — forwarded by Compose, which requires publishing the port (see the commented example in `compose.yaml`) |
| `FIRE_STARTER_REPORTS_DIR` | `reports` in TUI mode / empty (stateless) in `-serve`; `none` disables | Optional local disk mirror for report files (`-reports-dir` flag overrides); in Compose the service is `read_only`, so pair it with the commented writable volume in `compose.yaml` and point the in-container value at the mount (e.g. `/reports`) |
| `FIRE_STARTER_LOG_FORMAT` | `text` (`json` in Compose) | `text` or `json` structured logs |
| `FIRE_STARTER_ALLOW_CUSTOM_BASE_URL` | `true` on loopback / `false` on non-loopback | Controls whether API callers may set arbitrary provider `base_url` |
| `FIRE_STARTER_ALLOWED_BASE_URLS` | _(empty)_ natively; `http://ollama:11434` in the Compose stack | Comma-separated allowlist of permitted custom `base_url` prefixes |
| `FIRE_STARTER_DENY_CIDRS` | Cloud metadata & link-local CIDRs on non-loopback | Comma-separated egress denylist enforced above target allowlists (`none` to disable) |
| `FIRE_STARTER_ALLOW_LOOPBACK_TARGET` | `false` | Opt-in to schedule loopback-resolving scan targets (dropped by default) |

**Out-of-band callbacks.** The OOB broker multiplexes callbacks for all concurrently running scans onto one HTTP surface: `/oob/{id}` on the main server port by default, or a dedicated listener bound to `FIRE_STARTER_OOB_ADDR` (e.g. `0.0.0.0:9090`, where callback paths are just `/{id}`). In both modes `FIRE_STARTER_OOB_HOST` names the public `host[:port]` that targets must be able to reach — point it at a domain/IP routable from the assessed network, never at loopback. Under Compose, using the dedicated listener requires publishing its port — uncomment the commented `ports:` example in [compose.yaml](../compose.yaml) (it pairs `FIRE_STARTER_OOB_PORT` with `FIRE_STARTER_OOB_ADDR`).
