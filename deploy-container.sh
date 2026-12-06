#!/usr/bin/env bash
# deploy-container.sh — run fire_starter in an Apple `container` (container CLI, macOS).
#
# Builds the image from the repo's Containerfile and runs the headless server
# (-serve) with the invocation directory (or --data-dir) bind-mounted at /data,
# so reports/ and finding exports are used in place.
#
# Usage:
#   ./deploy-container.sh [--data-dir DIR] [--port N] [--token T] [--no-rebuild] [-- <binary args...>]
#
#   --data-dir DIR   host dir mounted at /data (default: the directory this
#                    script is launched from, i.e. $PWD)
#   --port N         host port (default 8765; container always listens on 8765)
#   --token T        API token (else $FIRE_STARTER_API_TOKEN, else generated
#                    and persisted to <data-dir>/.fire_starter_api_token)
#   --no-rebuild     reuse the existing fire-starter:latest image
#   -- EXTRA...      appended as fire_starter args (e.g. -- -max-scans 4)
#
# NOTE: the app's state lives in PostgreSQL, not in the data dir. This script
# starts the database container first (scripts/start-db.sh, idempotent) and
# wires the app to it via FIRE_STARTER_DB_URI. The mounted data dir holds
# reports/ and finding exports. Legacy fire_starter.db (SQLite) is ignored.
set -euo pipefail

PORT=8765
DATA_DIR="$PWD"
TOKEN_ARG=""
NO_REBUILD=0
EXTRA_ARGS=()

while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir) DATA_DIR="${2:?--data-dir needs a value}"; shift 2 ;;
    --port) PORT="${2:?--port needs a value}"; shift 2 ;;
    --token) TOKEN_ARG="${2:?--token needs a value}"; shift 2 ;;
    --no-rebuild) NO_REBUILD=1; shift ;;
    --) shift; EXTRA_ARGS=("$@"); break ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

# Preflight
if ! command -v container >/dev/null 2>&1; then
  echo "error: Apple 'container' CLI not found. Install it first:" >&2
  echo "  https://github.com/apple/container (macOS 26+ / containerization)" >&2
  exit 1
fi
container ls >/dev/null 2>&1 || container system start

DATA_DIR="$(cd "$DATA_DIR" && pwd)"
if [ ! -d "$DATA_DIR" ] || [ ! -w "$DATA_DIR" ]; then
  echo "error: data dir '$DATA_DIR' must be an existing writable directory" >&2
  exit 1
fi
REPO_DIR="$(cd "$(dirname "$0")" && pwd)"

# Token: --token > $FIRE_STARTER_API_TOKEN > generated + persisted
TOKEN_FILE="$DATA_DIR/.fire_starter_api_token"
TOKEN_PRINTED=0
if [ -n "$TOKEN_ARG" ]; then
  TOKEN="$TOKEN_ARG"
elif [ -n "${FIRE_STARTER_API_TOKEN:-}" ]; then
  TOKEN="$FIRE_STARTER_API_TOKEN"
else
  if [ -s "$TOKEN_FILE" ]; then
    TOKEN="$(cat "$TOKEN_FILE")"
  else
    TOKEN="$(openssl rand -hex 32)"
    umask 177; printf '%s\n' "$TOKEN" > "$TOKEN_FILE"; umask 022
    echo "generated API token (persisted to $TOKEN_FILE): $TOKEN"
    TOKEN_PRINTED=1
  fi
fi

# Replace any previous instance
container stop fire-starter >/dev/null 2>&1 || true
container rm fire-starter >/dev/null 2>&1 || true

# Build
if [ "$NO_REBUILD" -eq 0 ]; then
  container build -t fire-starter:latest "$REPO_DIR"
fi

# LLM provider keys: forward only those present in the host env (-e KEY inherits value)
ENV_PASSTHROUGH=()
for key in OPENAI_API_KEY ANTHROPIC_API_KEY GEMINI_API_KEY; do
  if [ -n "${!key:-}" ]; then
    ENV_PASSTHROUGH+=(-e "$key")
  fi
done

# Database: bring PostgreSQL up first (idempotent; honors the same
# FIRE_STARTER_PG_* / DB_* env overrides as scripts/start-db.sh).
PG_CONTAINER_NAME="${PG_CONTAINER_NAME:-fire-starter-postgres}"
DB_NAME="${DB_NAME:-fire_starter}"
DB_USER="${DB_USER:-postgres}"
DB_PASS="${DB_PASS:-${FIRE_STARTER_PG_PASSWORD:-fire_starter}}"
DB_PORT="${DB_PORT:-${FIRE_STARTER_PG_PORT:-5433}}"
"$REPO_DIR/scripts/start-db.sh" start

# App->DB DSN: prefer the PG container's bridge IP (container-to-container on
# 5432); fall back to the host loopback mapping, which the app container may
# not be able to reach.
PG_BIN="${CONTAINER_BIN:-}"
if [ -z "$PG_BIN" ]; then
  if command -v container >/dev/null 2>&1; then PG_BIN="container"
  elif command -v docker >/dev/null 2>&1; then PG_BIN="docker"
  fi
fi
PG_IP=""
if [ "$PG_BIN" = "container" ]; then
  # `container ls` prints the bridge IP as a CIDR-suffixed column; take the
  # first IPv4-looking field on this container's row (column order varies).
  PG_IP="$(container ls 2>/dev/null | awk -v n="$PG_CONTAINER_NAME" '
    $1 == n {
      for (i = 2; i <= NF; i++)
        if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/) {
          sub(/\/.*/, "", $i); print $i; exit
        }
    }')"
elif [ -n "$PG_BIN" ]; then
  PG_IP="$("$PG_BIN" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$PG_CONTAINER_NAME" 2>/dev/null || true)"
fi
if [ -n "$PG_IP" ]; then
  DB_URI="postgres://${DB_USER}:${DB_PASS}@${PG_IP}:5432/${DB_NAME}?sslmode=disable"
else
  DB_URI="postgres://${DB_USER}:${DB_PASS}@127.0.0.1:${DB_PORT}/${DB_NAME}?sslmode=disable"
  echo "warning: could not resolve the PostgreSQL container IP; using host loopback DSN ${DB_URI}" >&2
  echo "warning: the app container may not be able to reach the host's 127.0.0.1:${DB_PORT}; scans will fail fast at startup if so" >&2
fi

container run -d --name fire-starter \
  -p "$PORT":8765 \
  --volume "$DATA_DIR":/data \
  --workdir /data \
  --uid "$(id -u)" --gid "$(id -g)" \
  -e FIRE_STARTER_API_TOKEN="$TOKEN" \
  -e FIRE_STARTER_DB_URI="$DB_URI" \
  "${ENV_PASSTHROUGH[@]+${ENV_PASSTHROUGH[@]}}" \
  fire-starter:latest -serve -addr 0.0.0.0:8765 "${EXTRA_ARGS[@]+${EXTRA_ARGS[@]}}"

# Health wait
ok=0
for _ in $(seq 1 30); do
  if curl -sf "http://localhost:$PORT/healthz" >/dev/null 2>&1; then ok=1; break; fi
  sleep 1
done
if [ "$ok" -ne 1 ]; then
  echo "error: container did not become healthy; logs:" >&2
  container logs fire-starter >&2 || true
  exit 1
fi

echo "fire_starter is up: http://localhost:$PORT"
echo "db: ${DB_URI//$DB_PASS/******}"
if [ "$TOKEN_PRINTED" -eq 1 ]; then
  echo "API token: $TOKEN (saved in $TOKEN_FILE)"
else
  echo "API token: $TOKEN_FILE (or --token / \$FIRE_STARTER_API_TOKEN)"
fi
echo "logs: container logs fire-starter"
