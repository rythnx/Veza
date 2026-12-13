#!/usr/bin/env bash
# ==============================================================================
# VEZA — Unified Local Developer CLI & Runtime Manager
# "A quieter place to talk."
#
# Primary Commands:
#   ./veza.sh setup    - First-time local setup & dependency verification
#   ./veza.sh start    - Start both backend and frontend services
#   ./veza.sh stop     - Stop all running VEZA services cleanly
#   ./veza.sh restart  - Restart all VEZA services
#   ./veza.sh status   - Check health and status of backend, frontend, and DB
#   ./veza.sh doctor   - Diagnose environment, dependencies, and configuration
#   ./veza.sh logs     - View and stream service logs
#   ./veza.sh help     - Show full command reference
# ==============================================================================
set -euo pipefail

# ─── Colors and Styling ───────────────────────────────────────────────────────
BOLD='\033[1m'
GOLD='\033[38;2;200;184;154m'
IVORY='\033[38;2;242;239;232m'
GRAY='\033[38;2;130;126;118m'
GREEN='\033[38;2;52;199;89m'
RED='\033[38;2;255;69;58m'
YELLOW='\033[38;2;255;204;0m'
NC='\033[0m'

# ─── Directories & Paths ──────────────────────────────────────────────────────
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="${REPO_ROOT}/backend"
FRONTEND_DIR="${REPO_ROOT}/frontend"
RUNTIME_DIR="${REPO_ROOT}/.veza_runtime"

BACKEND_PID_FILE="${RUNTIME_DIR}/backend.pid"
FRONTEND_PID_FILE="${RUNTIME_DIR}/frontend.pid"
BACKEND_LOG="${RUNTIME_DIR}/backend.log"
FRONTEND_LOG="${RUNTIME_DIR}/frontend.log"

# Default Ports
BACKEND_PORT=8080
FRONTEND_PORT=5173

# ─── Banner ───────────────────────────────────────────────────────────────────
print_banner() {
  echo -e "\n${BOLD}${GOLD}✦ VEZA${NC} ${IVORY}— A quieter place to talk.${NC}"
}

# ─── Ensure Runtime Directory ─────────────────────────────────────────────────
ensure_runtime_dir() {
  mkdir -p "${RUNTIME_DIR}"
}

# ─── Helper: Check Port Listening ─────────────────────────────────────────────
is_port_open() {
  local port="$1"
  if (echo >/dev/tcp/127.0.0.1/"${port}") 2>/dev/null; then
    return 0
  fi
  return 1
}

# Helper: Find PID listening on port
get_port_pid() {
  local port="$1"
  if command -v lsof >/dev/null 2>&1; then
    lsof -ti ":${port}" 2>/dev/null | head -n1 || true
  elif command -v fuser >/dev/null 2>&1; then
    fuser "${port}/tcp" 2>/dev/null | awk '{print $1}' || true
  elif command -v ss >/dev/null 2>&1; then
    ss -tlpn 2>/dev/null | grep ":${port} " | grep -oP 'pid=\K[0-9]+' | head -n1 || true
  fi
}

# Helper: Check if a PID is alive
is_pid_alive() {
  local pid="$1"
  if [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null; then
    return 0
  fi
  return 1
}

# ─── Helper: Load & Synchronize Environment ───────────────────────────────────
load_env() {
  if [ ! -f "${REPO_ROOT}/.env" ]; then
    if [ -f "${BACKEND_DIR}/.env" ]; then
      cp "${BACKEND_DIR}/.env" "${REPO_ROOT}/.env"
      chmod 600 "${REPO_ROOT}/.env" 2>/dev/null || true
    elif [ -f "${REPO_ROOT}/.env.example" ]; then
      cp "${REPO_ROOT}/.env.example" "${REPO_ROOT}/.env"
      chmod 600 "${REPO_ROOT}/.env" 2>/dev/null || true
    fi
  fi

  if [ -f "${REPO_ROOT}/.env" ]; then
    chmod 600 "${REPO_ROOT}/.env" 2>/dev/null || true
    while IFS= read -r line || [ -n "${line}" ]; do
      line="${line%$'\r'}"
      case "${line}" in
        ""|\#*) continue ;;
      esac
      if [[ "${line}" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
        local k="${BASH_REMATCH[1]}"
        local v="${BASH_REMATCH[2]}"
        if [[ "${v}" =~ ^\"(.*)\"$ ]] || [[ "${v}" =~ ^\'(.*)\'$ ]]; then
          v="${BASH_REMATCH[1]}"
        fi
        export "${k}=${v}"
      fi
    done < "${REPO_ROOT}/.env"

    # Seed backend/.env only if missing; never overwrite customized backend/.env
    if [ ! -f "${BACKEND_DIR}/.env" ]; then
      cp "${REPO_ROOT}/.env" "${BACKEND_DIR}/.env"
      chmod 600 "${BACKEND_DIR}/.env" 2>/dev/null || true
    fi
  fi

  BACKEND_PORT="${PORT:-8080}"
}

# ─── Helper: Check Database Connection via Pure Go dbcheck ────────────────────
check_db_connectivity() {
  load_env
  if [ -z "${DATABASE_URL:-}" ]; then
    return 1
  fi
  (cd "${BACKEND_DIR}" && go run ./cmd/dbcheck >/dev/null 2>&1)
}

# ─── Helper: Get Local LAN IP ─────────────────────────────────────────────────
get_lan_ip() {
  hostname -I 2>/dev/null | awk '{print $1}' || ip -4 addr show 2>/dev/null | grep -oP '(?<=inet\s)\d+(\.\d+){3}' | grep -v '127.0.0.1' | head -n1 || echo ""
}

# ==============================================================================
# COMMAND: setup
# ==============================================================================
cmd_setup() {
  exec "${REPO_ROOT}/veza" setup "$@"
}

# ==============================================================================
# COMMAND: stop
# ==============================================================================
cmd_stop() {
  ensure_runtime_dir
  local stopped_any=false

  echo -e "${GRAY}Stopping VEZA services...${NC}"

  # 1. Stop backend by PID file
  if [ -f "${BACKEND_PID_FILE}" ]; then
    local b_pid
    b_pid="$(cat "${BACKEND_PID_FILE}" 2>/dev/null || true)"
    if [ -n "${b_pid}" ] && is_pid_alive "${b_pid}"; then
      kill "${b_pid}" 2>/dev/null || true
      local waited=0
      while is_pid_alive "${b_pid}" && [ "${waited}" -lt 5 ]; do
        sleep 0.5
        waited=$((waited + 1))
      done
      if is_pid_alive "${b_pid}"; then
        kill -9 "${b_pid}" 2>/dev/null || true
      fi
      stopped_any=true
    fi
    rm -f "${BACKEND_PID_FILE}"
  fi

  # 2. Stop frontend by PID file
  if [ -f "${FRONTEND_PID_FILE}" ]; then
    local f_pid
    f_pid="$(cat "${FRONTEND_PID_FILE}" 2>/dev/null || true)"
    if [ -n "${f_pid}" ] && is_pid_alive "${f_pid}"; then
      kill "${f_pid}" 2>/dev/null || true
      local waited=0
      while is_pid_alive "${f_pid}" && [ "${waited}" -lt 5 ]; do
        sleep 0.5
        waited=$((waited + 1))
      done
      if is_pid_alive "${f_pid}"; then
        kill -9 "${f_pid}" 2>/dev/null || true
      fi
      stopped_any=true
    fi
    rm -f "${FRONTEND_PID_FILE}"
  fi

  # 3. Clean up any orphaned processes on target ports
  load_env
  local port_b_pid
  port_b_pid="$(get_port_pid "${BACKEND_PORT}")"
  if [ -n "${port_b_pid}" ] && is_pid_alive "${port_b_pid}"; then
    kill "${port_b_pid}" 2>/dev/null || true
    stopped_any=true
  fi

  local port_f_pid
  port_f_pid="$(get_port_pid "${FRONTEND_PORT}")"
  if [ -n "${port_f_pid}" ] && is_pid_alive "${port_f_pid}"; then
    kill "${port_f_pid}" 2>/dev/null || true
    stopped_any=true
  fi

  if [ "${stopped_any}" = true ]; then
    echo -e "${GREEN}✓${NC} All VEZA services stopped cleanly."
  else
    echo -e "${GRAY}No active VEZA services found.${NC}"
  fi
}

# ==============================================================================
# COMMAND: start
# ==============================================================================
cmd_start() {
  local daemon_mode=false
  for arg in "$@"; do
    if [ "${arg}" = "-d" ] || [ "${arg}" = "--daemon" ] || [ "${arg}" = "--background" ]; then
      daemon_mode=true
    fi
  done

  print_banner
  ensure_runtime_dir
  load_env

  # Pre-flight 1: Check Database
  echo -e "${GRAY}Validating database connectivity...${NC}"
  if ! check_db_connectivity; then
    echo -e "${RED}Error:${NC} Cannot connect to PostgreSQL database."
    echo -e "  DATABASE_URL: ${GRAY}${DATABASE_URL:-not set}${NC}"
    echo -e "  Please ensure PostgreSQL is running before starting VEZA."
    echo -e "  Run ${BOLD}./veza.sh doctor${NC} for diagnostics."
    exit 1
  fi
  echo -e "${GREEN}✓${NC} Database verified"

  # Pre-flight 2: Check for existing processes
  if [ -f "${BACKEND_PID_FILE}" ]; then
    local old_b_pid
    old_b_pid="$(cat "${BACKEND_PID_FILE}" 2>/dev/null || true)"
    if [ -n "${old_b_pid}" ] && is_pid_alive "${old_b_pid}"; then
      echo -e "${YELLOW}!${NC} Backend already running on PID ${old_b_pid}."
      echo -e "  Use ${BOLD}./veza.sh restart${NC} to restart all services."
      exit 0
    fi
  fi

  # Pre-flight 3: Ensure binary exists
  if [ ! -f "${BACKEND_DIR}/bin/api" ]; then
    echo -e "${GRAY}Compiling backend binary...${NC}"
    mkdir -p "${BACKEND_DIR}/bin"
    (cd "${BACKEND_DIR}" && go build -o bin/api ./cmd/api)
  fi

  # Launch Backend
  echo -e "${GRAY}Starting Go backend server on :${BACKEND_PORT}...${NC}"
  (
    cd "${BACKEND_DIR}"
    nohup ./bin/api >> "${BACKEND_LOG}" 2>&1 &
    echo $! > "${BACKEND_PID_FILE}"
  )
  local new_b_pid
  new_b_pid="$(cat "${BACKEND_PID_FILE}" 2>/dev/null || true)"

  # Launch Frontend (Vite Dev Server)
  echo -e "${GRAY}Starting Vite dev server on :${FRONTEND_PORT}...${NC}"
  (
    cd "${FRONTEND_DIR}"
    nohup npm run dev -- --host 0.0.0.0 --port "${FRONTEND_PORT}" >> "${FRONTEND_LOG}" 2>&1 &
    echo $! > "${FRONTEND_PID_FILE}"
  )
  local new_f_pid
  new_f_pid="$(cat "${FRONTEND_PID_FILE}" 2>/dev/null || true)"

  # Wait for backend health probe
  local ready=false
  for _ in {1..15}; do
    if is_port_open "${BACKEND_PORT}" && curl -s --max-time 2 -f "http://127.0.0.1:${BACKEND_PORT}/health" >/dev/null 2>&1; then
      ready=true
      break
    fi
    sleep 0.4
  done

  local lan_ip
  lan_ip="$(get_lan_ip)"

  if [ "${ready}" = true ]; then
    echo -e "\n${BOLD}${GREEN}✦ VEZA is running and ready!${NC}"
  else
    echo -e "\n${BOLD}${YELLOW}! VEZA backend did not pass /health check in time; inspect ${BACKEND_LOG}.${NC}"
  fi
  echo -e "───────────────────────────────────────────────────────"
  echo -e "  ${BOLD}Desktop (Unified Host):${NC}  http://localhost:${BACKEND_PORT}"
  echo -e "  ${BOLD}Desktop (Vite Dev):${NC}      http://localhost:${FRONTEND_PORT}"
  if [ -n "${lan_ip}" ]; then
    echo -e "  ${BOLD}Mobile LAN (Unified):${NC}    http://${lan_ip}:${BACKEND_PORT}"
    echo -e "  ${BOLD}Mobile LAN (Vite Dev):${NC}   http://${lan_ip}:${FRONTEND_PORT}"
  fi
  echo -e "───────────────────────────────────────────────────────"
  echo -e "  • Backend PID:   ${GRAY}${new_b_pid}${NC}"
  echo -e "  • Frontend PID:  ${GRAY}${new_f_pid}${NC}"
  echo -e "  • Backend Log:   ${GRAY}${BACKEND_LOG}${NC}"
  echo -e "  • Frontend Log:  ${GRAY}${FRONTEND_LOG}${NC}"
  echo -e "───────────────────────────────────────────────────────"

  if [ "${daemon_mode}" = true ]; then
    echo -e "  ${GREEN}✓${NC} Started in background."
    echo -e "  Run ${BOLD}./veza.sh status${NC} to check health."
    echo -e "  Run ${BOLD}./veza.sh logs -f${NC} to follow output."
    echo -e "  Run ${BOLD}./veza.sh stop${NC} to stop services.\n"
    exit 0
  fi

  echo -e "${GRAY}Streaming live logs (Press Ctrl+C to stop services)...${NC}\n"

  # Trap SIGINT/SIGTERM to stop services when user presses Ctrl+C in foreground
  cleanup_foreground() {
    echo -e "\n${GRAY}Caught shutdown signal...${NC}"
    cmd_stop
    exit 0
  }
  trap cleanup_foreground SIGINT SIGTERM

  # Stream logs in foreground
  tail -n 20 -f "${BACKEND_LOG}" "${FRONTEND_LOG}" 2>/dev/null || true
}

# ==============================================================================
# COMMAND: restart
# ==============================================================================
cmd_restart() {
  cmd_stop
  sleep 1
  cmd_start "$@"
}

# ==============================================================================
# COMMAND: status
# ==============================================================================
cmd_status() {
  print_banner
  ensure_runtime_dir
  load_env

  echo -e "${BOLD}VEZA Service Status:${NC}\n"

  # 1. Database
  echo -n "  • PostgreSQL Database:    "
  if check_db_connectivity; then
    echo -e "${GREEN}● ONLINE${NC} ${GRAY}(Connected via DATABASE_URL)${NC}"
  else
    echo -e "${RED}○ OFFLINE${NC} ${GRAY}(Unreachable via DATABASE_URL)${NC}"
  fi

  # 2. Backend
  echo -n "  • Go Backend API Server:  "
  local b_pid=""
  if [ -f "${BACKEND_PID_FILE}" ]; then
    b_pid="$(cat "${BACKEND_PID_FILE}" 2>/dev/null || true)"
  fi
  if [ -z "${b_pid}" ] || ! is_pid_alive "${b_pid}"; then
    b_pid="$(get_port_pid "${BACKEND_PORT}")"
  fi

  local b_health
  b_health="$(curl -s --max-time 2 -o /dev/null -w "%{http_code}" "http://127.0.0.1:${BACKEND_PORT}/health" 2>/dev/null || echo "000")"

  if [ "${b_health}" = "200" ]; then
    echo -e "${GREEN}● RUNNING${NC} ${GRAY}(PID: ${b_pid:-active}, Port: :${BACKEND_PORT}, Health: HTTP 200 OK)${NC}"
  elif [ -n "${b_pid}" ] && is_pid_alive "${b_pid}"; then
    echo -e "${YELLOW}▲ INITIALIZING${NC} ${GRAY}(PID: ${b_pid}, Port: :${BACKEND_PORT})${NC}"
  else
    echo -e "${RED}○ STOPPED${NC} ${GRAY}(Port :${BACKEND_PORT} inactive)${NC}"
  fi

  # 3. Frontend
  echo -n "  • Vite Frontend Dev:      "
  local f_pid=""
  if [ -f "${FRONTEND_PID_FILE}" ]; then
    f_pid="$(cat "${FRONTEND_PID_FILE}" 2>/dev/null || true)"
  fi
  if [ -z "${f_pid}" ] || ! is_pid_alive "${f_pid}"; then
    f_pid="$(get_port_pid "${FRONTEND_PORT}")"
  fi

  local f_code
  f_code="$(curl -s --max-time 2 -o /dev/null -w "%{http_code}" "http://127.0.0.1:${FRONTEND_PORT}" 2>/dev/null || echo "000")"

  if [ "${f_code}" = "200" ] || [ "${f_code}" = "304" ]; then
    echo -e "${GREEN}● RUNNING${NC} ${GRAY}(PID: ${f_pid:-active}, Port: :${FRONTEND_PORT}, HTTP ${f_code})${NC}"
  elif [ -n "${f_pid}" ] && is_pid_alive "${f_pid}"; then
    echo -e "${YELLOW}▲ INITIALIZING${NC} ${GRAY}(PID: ${f_pid}, Port: :${FRONTEND_PORT})${NC}"
  else
    echo -e "${RED}○ STOPPED${NC} ${GRAY}(Port :${FRONTEND_PORT} inactive)${NC}"
  fi

  echo -e "\n${BOLD}Runtime Logs:${NC}"
  echo -e "  • Backend Log:  ${GRAY}${BACKEND_LOG}${NC}"
  echo -e "  • Frontend Log: ${GRAY}${FRONTEND_LOG}${NC}\n"
}

# ==============================================================================
# COMMAND: doctor
# ==============================================================================
cmd_doctor() {
  print_banner
  echo -e "${BOLD}System Diagnostics & Health Check:${NC}\n"

  local passed=0
  local warnings=0
  local failed=0

  # 1. OS & Shell
  echo -n "  [1/9] Operating System:        "
  local os_type
  os_type="$(uname -s)"
  echo -e "${GREEN}✓ PASS${NC} ${GRAY}(${os_type} $(uname -m))${NC}"
  passed=$((passed + 1))

  # 2. Go
  echo -n "  [2/9] Go Toolchain:            "
  if command -v go >/dev/null 2>&1; then
    local go_ver
    go_ver="$(go version)"
    echo -e "${GREEN}✓ PASS${NC} ${GRAY}(${go_ver})${NC}"
    passed=$((passed + 1))
  else
    echo -e "${RED}✗ FAIL${NC} ${YELLOW}(Go missing — install from https://go.dev/dl/)${NC}"
    failed=$((failed + 1))
  fi

  # 3. Node.js
  echo -n "  [3/9] Node.js Runtime:         "
  if command -v node >/dev/null 2>&1; then
    local node_ver
    node_ver="$(node --version)"
    echo -e "${GREEN}✓ PASS${NC} ${GRAY}(${node_ver})${NC}"
    passed=$((passed + 1))
  else
    echo -e "${RED}✗ FAIL${NC} ${YELLOW}(Node.js missing — install v18+ from https://nodejs.org/)${NC}"
    failed=$((failed + 1))
  fi

  # 4. npm
  echo -n "  [4/9] npm Package Manager:     "
  if command -v npm >/dev/null 2>&1; then
    local npm_ver
    npm_ver="$(npm --version)"
    echo -e "${GREEN}✓ PASS${NC} ${GRAY}(v${npm_ver})${NC}"
    passed=$((passed + 1))
  else
    echo -e "${RED}✗ FAIL${NC} ${YELLOW}(npm missing)${NC}"
    failed=$((failed + 1))
  fi

  # 5. Environment configuration
  echo -n "  [5/9] Environment (.env):      "
  if [ -f "${REPO_ROOT}/.env" ]; then
    echo -e "${GREEN}✓ PASS${NC} ${GRAY}(Found ${REPO_ROOT}/.env)${NC}"
    passed=$((passed + 1))
  else
    echo -e "${YELLOW}! WARN${NC} ${GRAY}(Missing .env — run './veza.sh setup' to generate)${NC}"
    warnings=$((warnings + 1))
  fi

  # 6. Database Connectivity
  echo -n "  [6/9] PostgreSQL Database:     "
  if check_db_connectivity; then
    echo -e "${GREEN}✓ PASS${NC} ${GRAY}(Connected and responding to queries)${NC}"
    passed=$((passed + 1))
  else
    echo -e "${RED}✗ FAIL${NC} ${YELLOW}(Cannot connect to DATABASE_URL)${NC}"
    echo -e "        ${GRAY}Troubleshooting: Start PostgreSQL (systemctl start postgresql or docker)${NC}"
    failed=$((failed + 1))
  fi

  # 7. Database Migrations
  local total_migrations
  total_migrations=$(ls "${BACKEND_DIR}"/migrations/[0-9][0-9][0-9]_*.sql 2>/dev/null | wc -l)
  echo -n "  [7/9] SQL Migrations:          "
  if [ "${total_migrations}" -gt 0 ]; then
    echo -e "${GREEN}✓ PASS${NC} ${GRAY}(All ${total_migrations} schema migrations present)${NC}"
    passed=$((passed + 1))
  else
    echo -e "${RED}✗ FAIL${NC} ${YELLOW}(No migration files found)${NC}"
    failed=$((failed + 1))
  fi

  # 8. Frontend Dependencies
  echo -n "  [8/9] Frontend Dependencies:   "
  if [ -d "${FRONTEND_DIR}/node_modules" ]; then
    echo -e "${GREEN}✓ PASS${NC} ${GRAY}(frontend/node_modules present)${NC}"
    passed=$((passed + 1))
  else
    echo -e "${YELLOW}! WARN${NC} ${GRAY}(Missing frontend/node_modules — run './veza.sh setup')${NC}"
    warnings=$((warnings + 1))
  fi

  # 9. Ports Availability
  echo -n "  [9/9] Port Allocations:        "
  load_env
  local b_pid
  b_pid="$(get_port_pid "${BACKEND_PORT}")"
  local f_pid
  f_pid="$(get_port_pid "${FRONTEND_PORT}")"

  if [ -z "${b_pid}" ] && [ -z "${f_pid}" ]; then
    echo -e "${GREEN}✓ PASS${NC} ${GRAY}(Ports :${BACKEND_PORT} and :${FRONTEND_PORT} are free)${NC}"
    passed=$((passed + 1))
  else
    echo -e "${GRAY}ACTIVE${NC} ${GRAY}(Ports :${BACKEND_PORT} and/or :${FRONTEND_PORT} currently in use)${NC}"
    passed=$((passed + 1))
  fi

  echo -e "\n───────────────────────────────────────────────────────"
  echo -e "Diagnostics summary: ${GREEN}${passed} passed${NC}, ${YELLOW}${warnings} warnings${NC}, ${RED}${failed} failed${NC}"

  if [ "${failed}" -eq 0 ]; then
    echo -e "${GREEN}✓ System is ready for VEZA development.${NC}\n"
    return 0
  else
    echo -e "${RED}✗ Please address the failed checks above before launching.${NC}\n"
    return 1
  fi
}

# ==============================================================================
# COMMAND: logs
# ==============================================================================
cmd_logs() {
  ensure_runtime_dir
  local target="all"
  local follow=false

  while [ $# -gt 0 ]; do
    case "$1" in
      -f|--follow)
        follow=true
        ;;
      backend|api|frontend|vite|all)
        target="$1"
        ;;
    esac
    shift
  done

  case "${target}" in
    backend|api)
      if [ ! -f "${BACKEND_LOG}" ]; then
        echo -e "${GRAY}No backend log file found at ${BACKEND_LOG}${NC}"
        exit 0
      fi
      if [ "${follow}" = true ]; then
        tail -n 50 -f "${BACKEND_LOG}"
      else
        tail -n 50 "${BACKEND_LOG}"
      fi
      ;;
    frontend|vite)
      if [ ! -f "${FRONTEND_LOG}" ]; then
        echo -e "${GRAY}No frontend log file found at ${FRONTEND_LOG}${NC}"
        exit 0
      fi
      if [ "${follow}" = true ]; then
        tail -n 50 -f "${FRONTEND_LOG}"
      else
        tail -n 50 "${FRONTEND_LOG}"
      fi
      ;;
    *)
      touch "${BACKEND_LOG}" "${FRONTEND_LOG}"
      if [ "${follow}" = true ]; then
        tail -n 30 -f "${BACKEND_LOG}" "${FRONTEND_LOG}"
      else
        echo -e "${BOLD}=== Backend Log (${BACKEND_LOG}) ===${NC}"
        tail -n 25 "${BACKEND_LOG}" || true
        echo -e "\n${BOLD}=== Frontend Log (${FRONTEND_LOG}) ===${NC}"
        tail -n 25 "${FRONTEND_LOG}" || true
      fi
      ;;
  esac
}

# ==============================================================================
# COMMAND: test / lint / build (Developer Shortcuts)
# ==============================================================================
cmd_test() {
  echo -e "${BOLD}Running VEZA automated test suites:${NC}\n"
  echo -e "${BOLD}1. Frontend Tests (Node.js test runner):${NC}"
  (cd "${FRONTEND_DIR}" && npm test)
  echo -e "\n${BOLD}2. Backend Tests (Go packages & PostgreSQL runtime):${NC}"
  (cd "${BACKEND_DIR}" && go test -count=1 ./...)
}

cmd_lint() {
  echo -e "${BOLD}Running ESLint on frontend codebase:${NC}"
  (cd "${FRONTEND_DIR}" && npm run lint)
}

cmd_build() {
  echo -e "${BOLD}Building production binaries & bundles:${NC}\n"
  mkdir -p "${BACKEND_DIR}/bin"
  (cd "${BACKEND_DIR}" && go build -o bin/api ./cmd/api)
  echo -e "${GREEN}✓${NC} Go backend compiled: ${BOLD}backend/bin/api${NC}"

  (cd "${FRONTEND_DIR}" && npm run build)
  echo -e "${GREEN}✓${NC} Frontend production bundle: ${BOLD}frontend/dist${NC}"
}

# ==============================================================================
# COMMAND: help
# ==============================================================================
cmd_help() {
  print_banner
  echo -e "Usage: ${BOLD}./veza.sh [command] [options]${NC}\n"
  echo -e "${BOLD}Core Commands:${NC}"
  echo -e "  ${GOLD}setup${NC}            First-time developer setup (checks deps, builds, configures DB)"
  echo -e "  ${GOLD}start [-d]${NC}       Start backend and frontend services (foreground or -d daemon)"
  echo -e "  ${GOLD}stop${NC}             Stop all running VEZA services cleanly"
  echo -e "  ${GOLD}restart [-d]${NC}     Restart all services"
  echo -e "  ${GOLD}status${NC}           Show status of backend, frontend, and PostgreSQL"
  echo -e "  ${GOLD}doctor${NC}           Diagnose environment, ports, and configuration health"
  echo -e "  ${GOLD}logs [-f] [tgt]${NC}  Inspect logs (tgt: 'backend', 'frontend', or default all; -f to follow)"
  echo -e "  ${GOLD}help${NC}             Show this reference menu"
  echo -e "\n${BOLD}Developer Commands:${NC}"
  echo -e "  ${GOLD}test${NC}             Run complete frontend and backend test suites"
  echo -e "  ${GOLD}lint${NC}             Run frontend ESLint style inspection"
  echo -e "  ${GOLD}build${NC}            Build Go backend binary and frontend client bundle"
  echo -e "\n${BOLD}Examples:${NC}"
  echo -e "  ./veza.sh setup          # Set up project on a fresh clone"
  echo -e "  ./veza.sh start          # Launch services in foreground"
  echo -e "  ./veza.sh start -d       # Launch services in background"
  echo -e "  ./veza.sh status         # Check service health"
  echo -e "  ./veza.sh logs -f        # Stream live log output"
  echo -e "  ./veza.sh stop           # Terminate all running VEZA processes\n"
}

# ==============================================================================
# CLI Entrypoint Router
# ==============================================================================
COMMAND="${1:-help}"
shift || true

case "${COMMAND}" in
  setup)
    cmd_setup "$@"
    ;;
  start)
    cmd_start "$@"
    ;;
  stop)
    cmd_stop "$@"
    ;;
  restart)
    cmd_restart "$@"
    ;;
  status)
    cmd_status "$@"
    ;;
  doctor)
    cmd_doctor "$@"
    ;;
  logs)
    cmd_logs "$@"
    ;;
  test)
    cmd_test "$@"
    ;;
  lint)
    cmd_lint "$@"
    ;;
  build)
    cmd_build "$@"
    ;;
  help|--help|-h)
    cmd_help "$@"
    ;;
  *)
    echo -e "${RED}Unknown command:${NC} '${COMMAND}'"
    echo -e "Run ${BOLD}./veza.sh help${NC} to view available commands.\n"
    exit 1
    ;;
esac
