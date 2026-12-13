#!/usr/bin/env bash
# VEZA — Developer Helper Script
# Provides portable CLI commands mirroring the Makefile for environments without 'make'.
set -e

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="${REPO_ROOT}/backend"
FRONTEND_DIR="${REPO_ROOT}/frontend"

usage() {
    echo ""
    echo "VEZA Developer CLI"
    echo "─────────────────────"
    echo "  ./dev.sh test           Run both frontend and backend tests"
    echo "  ./dev.sh lint           Run frontend linter"
    echo "  ./dev.sh build          Build both frontend and backend binaries"
    echo "  ./dev.sh frontend-dev   Start Vite dev server on :5173"
    echo "  ./dev.sh frontend-test  Run frontend crypto tests"
    echo "  ./dev.sh backend-build  Compile Go binary to backend/bin/api"
    echo "  ./dev.sh backend-test   Run Go unit tests"
    echo "  ./dev.sh backend-run    Run the Go API server (requires backend/.env)"
    echo "  ./dev.sh db-migrate     Run SQL migrations (requires DATABASE_URL)"
    echo ""
}

case "$1" in
    test)
        echo "=== Running Frontend Tests ==="
        cd "${FRONTEND_DIR}" && npm test
        echo ""
        echo "=== Running Backend Tests ==="
        cd "${BACKEND_DIR}" && go test ./... -v
        ;;
    lint)
        cd "${FRONTEND_DIR}" && npm run lint
        ;;
    build)
        echo "=== Building Frontend ==="
        cd "${FRONTEND_DIR}" && npm run build
        echo ""
        echo "=== Building Backend ==="
        mkdir -p "${BACKEND_DIR}/bin"
        cd "${BACKEND_DIR}" && go build -o bin/api ./cmd/api
        echo "Build complete."
        ;;
    frontend-dev)
        cd "${FRONTEND_DIR}" && npm run dev
        ;;
    frontend-test)
        cd "${FRONTEND_DIR}" && npm test
        ;;
    backend-build)
        mkdir -p "${BACKEND_DIR}/bin"
        cd "${BACKEND_DIR}" && go build -o bin/api ./cmd/api
        ;;
    backend-test)
        cd "${BACKEND_DIR}" && go test ./... -v
        ;;
    backend-run)
        if [ ! -f "${BACKEND_DIR}/.env" ]; then
            echo "ERROR: ${BACKEND_DIR}/.env not found. Copy .env.example and fill in values."
            exit 1
        fi
        cd "${BACKEND_DIR}" && set -a && . .env && set +a && go run ./cmd/api
        ;;
    db-migrate)
        DB_URL="${DATABASE_URL:-$(grep '^DATABASE_URL=' "${BACKEND_DIR}/.env" 2>/dev/null | head -n1 | cut -d= -f2- | sed -e 's/^["'\'']//' -e 's/["'\'']$//')}"
        if [ -z "${DB_URL}" ]; then
            echo "ERROR: DATABASE_URL not set. Provide as environment variable or in backend/.env"
            exit 1
        fi
        for f in "${BACKEND_DIR}"/migrations/[0-9][0-9][0-9]_*.sql; do
            echo "Applying $f..."
            psql "${DB_URL}" -v ON_ERROR_STOP=1 -f "$f"
        done
        echo "Migrations complete."
        ;;
    *)
        usage
        exit 1
        ;;
esac
