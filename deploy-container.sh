#!/usr/bin/env bash
# deploy-container.sh — build and run the containerized fire_starter Server + Web UI
# with PostgreSQL using Docker, Podman, or Apple `container`.
#
# For multi-container / cloud VM deployments, prefer `docker compose up -d`
# (see compose.yaml and docs/deployment.md).
#
# Usage:
#   ./deploy-container.sh [--port N] [--token T] [--allow-unauthenticated] [--no-rebuild] [-- <binary args...>]
set -euo pipefail

PORT=8765
TOKEN_ARG=""
ALLOW_UNAUTH="${FIRE_STARTER_ALLOW_UNAUTHENTICATED:-false}"
NO_REBUILD=0
EXTRA_ARGS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="${2:?--port needs a value}"; shift 2 ;;
    --token) TOKEN_ARG="${2:?--token needs a value}"; shift 2 ;;
    --allow-unauthenticated) ALLOW_UNAUTH="true"; shift ;;
    --no-rebuild) NO_REBUILD=1; shift ;;
    --) shift; EXTRA_ARGS=("$@"); break ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

REPO_DIR="$(cd "$(dirname "$0")" && pwd)"

# Detect container runtime: honor CONTAINER_BIN, else prefer docker, podman, container.
CLI="${CONTAINER_BIN:-}"
if [ -z "$CLI" ]; then
  if command -v docker >/dev/null 2>&1; then CLI="docker"
  elif command -v podman >/dev/null 2>&1; then CLI="podman"
  elif command -v container >/dev/null 2>&1; then CLI="container"
  else
    echo "error: no container runtime found (install docker, podman, or Apple container)" >&2
    exit 1
  fi
fi

if [ "$CLI" = "container" ]; then
  container ls >/dev/null 2>&1 || container system start
fi

# API token: required on 0.0.0.0 unless --allow-unauthenticated is set.
TOKEN=""
if [ -n "$TOKEN_ARG" ]; then
  TOKEN="$TOKEN_ARG"
elif [ -n "${FIRE_STARTER_API_TOKEN:-}" ]; then
  TOKEN="$FIRE_STARTER_API_TOKEN"
elif [ "$ALLOW_UNAUTH" != "true" ]; then
  TOKEN="$(openssl rand -hex 32)"
  echo "generated ephemeral API token: $TOKEN"
fi

# Replace any previous instance
"$CLI" stop fire-starter >/dev/null 2>&1 || true
"$CLI" rm fire-starter >/dev/null 2>&1 || true

# Build image
if [ "$NO_REBUILD" -eq 0 ]; then
  if [ "$CLI" = "container" ]; then
    "$CLI" build -t fire-starter:latest "$REPO_DIR"
  else
    "$CLI" build -f "$REPO_DIR/Containerfile" -t fire-starter:latest "$REPO_DIR"
  fi
fi

# Database: use external FIRE_STARTER_DB_URI if set, else start local Postgres container.
DB_URI="${FIRE_STARTER_DB_URI:-}"
DB_PASS="${DB_PASS:-${FIRE_STARTER_PG_PASSWORD:-fire_starter}}"
if [ -z "$DB_URI" ]; then
  PG_CONTAINER_NAME="${PG_CONTAINER_NAME:-fire-starter-postgres}"
  DB_NAME="${DB_NAME:-fire_starter}"
  DB_USER="${DB_USER:-postgres}"
  DB_PORT="${DB_PORT:-${FIRE_STARTER_PG_PORT:-5433}}"
  CONTAINER_BIN="$CLI" "$REPO_DIR/scripts/start-db.sh" start

  PG_IP=""
  if [ "$CLI" = "container" ]; then
    PG_IP="$(container ls 2>/dev/null | awk -v n="$PG_CONTAINER_NAME" '
      $1 == n {
        for (i = 2; i <= NF; i++)
          if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/) {
            sub(/\/.*/, "", $i); print $i; exit
          }
      }')"
  else
    PG_IP="$("$CLI" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$PG_CONTAINER_NAME" 2>/dev/null || true)"
  fi
  if [ -n "$PG_IP" ]; then
    DB_URI="postgres://${DB_USER}:${DB_PASS}@${PG_IP}:5432/${DB_NAME}?sslmode=disable"
  else
    DB_URI="postgres://${DB_USER}:${DB_PASS}@host.docker.internal:${DB_PORT}/${DB_NAME}?sslmode=disable"
  fi
fi

ENV_PASSTHROUGH=()
for key in OPENROUTER_API_KEY FIRE_STARTER_ALLOW_LOOPBACK_TARGET FIRE_STARTER_DB_BACKEND FIRE_STARTER_MAX_SCANS FIRE_STARTER_OOB_HOST FIRE_STARTER_OOB_ADDR FIRE_STARTER_CORS_ORIGIN FIRE_STARTER_LOG_FORMAT FIRE_STARTER_ALLOW_CUSTOM_BASE_URL FIRE_STARTER_ALLOWED_BASE_URLS FIRE_STARTER_DENY_CIDRS FIRE_STARTER_REPORTS_DIR; do
  if [ -n "${!key:-}" ]; then
    ENV_PASSTHROUGH+=(-e "$key")
  fi
done
if [ -n "$TOKEN" ]; then
  ENV_PASSTHROUGH+=(-e "FIRE_STARTER_API_TOKEN=$TOKEN")
fi
if [ "$ALLOW_UNAUTH" = "true" ]; then
  ENV_PASSTHROUGH+=(-e "FIRE_STARTER_ALLOW_UNAUTHENTICATED=true")
fi

SECURITY_FLAGS=()
if [ "$CLI" != "container" ]; then
  SECURITY_FLAGS=(--read-only --tmpfs /tmp --security-opt no-new-privileges:true)
fi

"$CLI" run -d --name fire-starter \
  "${SECURITY_FLAGS[@]+${SECURITY_FLAGS[@]}}" \
  -p "127.0.0.1:${PORT}:8765" \
  -e FIRE_STARTER_DB_URI="$DB_URI" \
  "${ENV_PASSTHROUGH[@]+${ENV_PASSTHROUGH[@]}}" \
  fire-starter:latest -serve "${EXTRA_ARGS[@]+${EXTRA_ARGS[@]}}"

# Wait for /readyz (confirms both HTTP server and DB connectivity)
ok=0
for _ in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:$PORT/readyz" >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
if [ "$ok" -ne 1 ]; then
  echo "error: container did not become ready; logs:" >&2
  "$CLI" logs fire-starter >&2 || true
  exit 1
fi

echo "fire_starter is up (runtime: $CLI): http://127.0.0.1:$PORT"
echo "db: ${DB_URI//$DB_PASS/******}"
echo "logs: $CLI logs fire-starter"
