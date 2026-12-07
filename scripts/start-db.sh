#!/usr/bin/env bash
# ==============================================================================
# Fire Starter PostgreSQL Database Container Manager
# Adapted from wintermute's pkg/ompdist/start-db.sh recipe.
# Supports: Apple Container ('container', preferred) and Docker ('docker')
# Persistent Storage: ${FIRE_STARTER_PG_DATA:-$HOME/fire_starter_postgres}
#                     -> /var/lib/postgresql/data
#
# The PGDATA=.../pgdata subdirectory is load-bearing: the virtiofs-mounted
# host dir does not preserve the 0700 permission postgres demands for its
# data root, so the real data dir lives one level down.
#
# The fire_starter binary applies its own schema migrations at startup;
# this script only ensures the server is up and the database exists.
# ==============================================================================

set -euo pipefail

PG_CONTAINER_NAME="${PG_CONTAINER_NAME:-fire-starter-postgres}"
PG_IMAGE="${PG_IMAGE:-postgres:16-alpine}"
PG_HOST_DIR="${PG_HOST_DIR:-${FIRE_STARTER_PG_DATA:-${HOME}/fire_starter_postgres}}"
DB_NAME="${DB_NAME:-fire_starter}"
DB_USER="${DB_USER:-postgres}"
DB_PASS="${DB_PASS:-${FIRE_STARTER_PG_PASSWORD:-fire_starter}}"
DB_PORT="${DB_PORT:-${FIRE_STARTER_PG_PORT:-5433}}"

# Determine container CLI binary: honor CONTAINER_BIN, else prefer docker, podman, container
# (matching deploy-container.sh so standalone and combined invocations never split runtimes).
find_container_cli() {
    if [ -n "${CONTAINER_BIN:-}" ] && command -v "$CONTAINER_BIN" >/dev/null 2>&1; then
        echo "$CONTAINER_BIN"
        return 0
    fi
    if command -v docker >/dev/null 2>&1; then
        echo "docker"
        return 0
    fi
    if command -v podman >/dev/null 2>&1; then
        echo "podman"
        return 0
    fi
    if command -v container >/dev/null 2>&1; then
        echo "container"
        return 0
    fi
    echo ""
}

CLI="$(find_container_cli)"

# Helper logging
BLUE='\033[0;34m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

info() { echo -e "${BLUE}[INFO]${NC} $*"; }
success() { echo -e "${GREEN}[SUCCESS]${NC} $*"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }

check_prerequisites() {
    if [ -z "$CLI" ]; then
        error "No supported container runtime ('container', 'docker', or 'podman') found in PATH."
        error "Please install Apple Containers (https://github.com/apple/container), Docker, or Podman."
        exit 1
    fi
    info "Using container runtime: ${CLI}"
}

ensure_runtime_active() {
    if [ "$CLI" = "container" ]; then
        if container list >/dev/null 2>&1; then
            return 0
        fi
        if ! container system status >/dev/null 2>&1; then
            info "Starting Apple Container system services..."
            container system start 2>/dev/null || warn "System start command returned non-zero, verifying if responsive..."
        fi
    elif [ "$CLI" = "docker" ] || [ "$CLI" = "podman" ]; then
        if ! "$CLI" info >/dev/null 2>&1; then
            error "${CLI} runtime is not responsive. Please start ${CLI} before running this script."
            exit 1
        fi
    fi
}

is_container_running() {
    if [ "$CLI" = "container" ]; then
        container list 2>/dev/null | awk '{print $1}' | grep -qx "$PG_CONTAINER_NAME"
    else
        "$CLI" ps --format '{{.Names}}' 2>/dev/null | grep -qx "$PG_CONTAINER_NAME"
    fi
}

container_exists() {
    if [ "$CLI" = "container" ]; then
        container list --all 2>/dev/null | awk '{print $1}' | grep -qx "$PG_CONTAINER_NAME"
    else
        "$CLI" ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "$PG_CONTAINER_NAME"
    fi
}

start_db() {
    check_prerequisites
    ensure_runtime_active

    info "Ensuring persistent host database directory exists at: ${PG_HOST_DIR}"
    mkdir -p "${PG_HOST_DIR}"
    chmod 777 "${PG_HOST_DIR}" 2>/dev/null || true

    if is_container_running; then
        success "PostgreSQL container '${PG_CONTAINER_NAME}' is already running."
    elif container_exists; then
        info "Reusing existing stopped container '${PG_CONTAINER_NAME}'..."
        "$CLI" start "$PG_CONTAINER_NAME"
        success "PostgreSQL container '${PG_CONTAINER_NAME}' started."
    else
        # Replace-previous-instance: clear any same-name leftover before run.
        "$CLI" rm -f "$PG_CONTAINER_NAME" 2>/dev/null || "$CLI" delete "$PG_CONTAINER_NAME" 2>/dev/null || true

        info "Launching PostgreSQL container with persistent volume mount [${PG_HOST_DIR} -> /var/lib/postgresql/data]..."
        "$CLI" run -d \
            --name "$PG_CONTAINER_NAME" \
            -p "127.0.0.1:${DB_PORT}:5432" \
            -v "${PG_HOST_DIR}:/var/lib/postgresql/data" \
            -e "PGDATA=/var/lib/postgresql/data/pgdata" \
            -e "POSTGRES_DB=${DB_NAME}" \
            -e "POSTGRES_USER=${DB_USER}" \
            -e "POSTGRES_PASSWORD=${DB_PASS}" \
            "$PG_IMAGE"

        success "PostgreSQL container '${PG_CONTAINER_NAME}' launched."
    fi

    wait_for_db
    ensure_db
}

wait_for_db() {
    info "Waiting for PostgreSQL service to accept connections..."
    local retries=30
    while [ $retries -gt 0 ]; do
        if ! is_container_running; then
            error "PostgreSQL container '${PG_CONTAINER_NAME}' stopped unexpectedly."
            info "Recent container logs:"
            "$CLI" logs "$PG_CONTAINER_NAME" 2>&1 | tail -n 25 || true
            exit 1
        fi
        # Probe over TCP (-h 127.0.0.1): the entrypoint's initdb bootstrap
        # server listens on the unix socket only, so this waits for the real
        # server before any psql follows.
        if "$CLI" exec "$PG_CONTAINER_NAME" pg_isready -h 127.0.0.1 -U "$DB_USER" -d postgres >/dev/null 2>&1; then
            success "PostgreSQL is ready and accepting connections on 127.0.0.1:${DB_PORT}."
            return 0
        fi
        sleep 1
        retries=$((retries - 1))
    done
    error "Timed out waiting for PostgreSQL to become ready."
    "$CLI" logs "$PG_CONTAINER_NAME" 2>&1 | tail -n 25 || true
    exit 1
}

# Best-effort database creation only. No schema here: the app runs its own
# migrations when it opens the database.
ensure_db() {
    local db_exists
    db_exists="$("$CLI" exec "$PG_CONTAINER_NAME" psql -U "$DB_USER" -d postgres -tAc "SELECT 1 FROM pg_database WHERE datname='${DB_NAME}'" 2>/dev/null || true)"
    if [ "$db_exists" = "1" ]; then
        success "Database '${DB_NAME}' already exists."
    else
        info "Database '${DB_NAME}' does not exist; creating..."
        if "$CLI" exec "$PG_CONTAINER_NAME" psql -U "$DB_USER" -d postgres -c "CREATE DATABASE \"${DB_NAME}\"" >/dev/null 2>&1; then
            success "Database '${DB_NAME}' created."
        else
            warn "Could not create database '${DB_NAME}' (it may already exist). fire_starter fails fast at startup if it is missing."
        fi
    fi
    info "Database storage path: ${PG_HOST_DIR}"
    info "Connection URI: postgres://${DB_USER}:${DB_PASS}@127.0.0.1:${DB_PORT}/${DB_NAME}?sslmode=disable"
}

# Stop keeps both the persistent data dir and the container definition, so the
# next start reuses the same container (and credentials) via `container start`.
stop_db() {
    check_prerequisites
    if ! container_exists; then
        warn "PostgreSQL container '${PG_CONTAINER_NAME}' not found; nothing to stop. Persistent data (if any) remains in ${PG_HOST_DIR}."
        return 0
    fi
    info "Stopping PostgreSQL container '${PG_CONTAINER_NAME}'..."
    "$CLI" stop "$PG_CONTAINER_NAME" 2>/dev/null || true
    success "PostgreSQL container stopped. Persistent data remains intact in ${PG_HOST_DIR}."
}

show_status() {
    check_prerequisites
    echo "=== Runtime CLI: ${CLI} ==="
    if [ "$CLI" = "container" ]; then
        container system status 2>/dev/null || true
        echo ""
        echo "=== Container List ==="
        container list --all 2>/dev/null || true
    else
        "$CLI" ps -a --filter "name=${PG_CONTAINER_NAME}" 2>/dev/null || true
    fi
    echo ""
    echo "=== Host Database Storage (${PG_HOST_DIR}) ==="
    if [ -d "$PG_HOST_DIR" ]; then
        ls -la "$PG_HOST_DIR"
    else
        echo "(directory does not exist yet)"
    fi
}

show_logs() {
    check_prerequisites
    "$CLI" logs "$PG_CONTAINER_NAME"
}

case "${1:-start}" in
    start)
        start_db
        ;;
    stop)
        stop_db
        ;;
    restart)
        stop_db
        start_db
        ;;
    status)
        show_status
        ;;
    logs)
        show_logs
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status|logs}"
        exit 1
        ;;
esac
