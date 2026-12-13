# VEZA — Makefile
# Common developer commands. Run from the repository root.

.PHONY: help test frontend-dev frontend-build frontend-lint frontend-test backend-build backend-run backend-test db-migrate db-create

BACKEND_DIR := backend
FRONTEND_DIR := frontend
DB_URL       ?= $(shell grep '^DATABASE_URL=' $(BACKEND_DIR)/.env 2>/dev/null | head -n1 | cut -d= -f2- | sed -e 's/^["'\'']//' -e 's/["'\'']$$//')

help:
	@echo ""
	@echo "VEZA Developer Commands"
	@echo "──────────────────────────"
	@echo "  make test              Run both frontend and backend tests"
	@echo "  make frontend-dev      Start Vite dev server on :5173"
	@echo "  make frontend-build    Production build (dist/)"
	@echo "  make frontend-lint     ESLint check"
	@echo "  make frontend-test     Run frontend crypto tests"
	@echo "  make backend-build     Compile Go binary to backend/bin/api"
	@echo "  make backend-run       Run the Go API server (requires .env)"
	@echo "  make backend-test      Run Go tests"
	@echo "  make db-create         Create the veza PostgreSQL database"
	@echo "  make db-migrate        Run SQL migration files in order"
	@echo ""

test: frontend-test backend-test

# ─── Frontend ─────────────────────────────────────────────────────────────────

frontend-dev:
	cd $(FRONTEND_DIR) && npm run dev

frontend-build:
	cd $(FRONTEND_DIR) && npm run build

frontend-lint:
	cd $(FRONTEND_DIR) && npm run lint

frontend-test:
	cd $(FRONTEND_DIR) && npm test

# ─── Backend ──────────────────────────────────────────────────────────────────

backend-build:
	mkdir -p $(BACKEND_DIR)/bin
	cd $(BACKEND_DIR) && go build -o bin/api ./cmd/api

backend-run: backend-build
	@if [ ! -f $(BACKEND_DIR)/.env ]; then \
		echo "ERROR: $(BACKEND_DIR)/.env not found. Copy .env.example and fill in values."; \
		exit 1; \
	fi
	cd $(BACKEND_DIR) && set -a && . .env && set +a && ./bin/api

backend-test:
	cd $(BACKEND_DIR) && go test ./... -v

# ─── Database ─────────────────────────────────────────────────────────────────

db-create:
	createdb veza || echo "Database 'veza' may already exist."

db-migrate:
	@if [ -z "$(DB_URL)" ]; then \
		echo "ERROR: DATABASE_URL not set. Run: make db-migrate DB_URL=postgres://..."; \
		exit 1; \
	fi
	@for f in $(BACKEND_DIR)/migrations/[0-9][0-9][0-9]_*.sql; do \
		echo "Applying $$f..."; \
		psql "$(DB_URL)" -v ON_ERROR_STOP=1 -f "$$f" || exit 1; \
	done
	@echo "Migrations complete."
