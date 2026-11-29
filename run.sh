#!/usr/bin/env bash
# NixShield — start the complete local application with one command.
# Starts the loopback API on 127.0.0.1:4780 and the Vite dashboard on
# 127.0.0.1:5173, then waits until both are ready.
#
# Usage: ./run.sh [--elevated]
#   --elevated  Run only the API as root so it can read firewall policy,
#               /etc/shadow, and sudoers. The dashboard stays unprivileged.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

API_PORT=4780
DASH_PORT=5173
if [[ -f .env ]]; then
  ENV_PORT="$(sed -n 's/^[[:space:]]*PORT[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' .env | tail -n 1)"
  [[ -n "$ENV_PORT" ]] && API_PORT="$ENV_PORT"
fi

# Stop anything already holding the ports so a restart cannot fail with EADDRINUSE.
free_port() {
  local port="$1" pids=""
  if command -v fuser >/dev/null 2>&1; then
    pids="$(fuser -n tcp "$port" 2>/dev/null | tr -s ' ' || true)"
  elif command -v lsof >/dev/null 2>&1; then
    pids="$(lsof -tiTCP:"$port" -sTCP:LISTEN 2>/dev/null | tr '\n' ' ' || true)"
  else
    printf 'Warning: fuser/lsof missing; cannot free port %s.\n' "$port" >&2
    return 0
  fi
  pids="$(printf '%s' "$pids" | tr '\n' ' ' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/[[:space:]][[:space:]]*/ /g')"
  [[ -z "$pids" ]] && return 0
  printf 'Freeing port %s (PID(s): %s)…\n' "$port" "$pids"
  # shellcheck disable=SC2086
  kill -TERM $pids 2>/dev/null || true
  sleep 1
  # shellcheck disable=SC2086
  kill -KILL $pids 2>/dev/null || true
}

ELEVATED=0
for arg in "$@"; do
  case "$arg" in
    --elevated|-e) ELEVATED=1 ;;
    --help|-h)
      printf 'Usage: %s [--elevated]\n' "$(basename "$0")"
      printf '  --elevated  Run the API as root for complete evidence (asks for sudo).\n'
      exit 0
      ;;
    *)
      printf 'Error: unknown option %s\n' "$arg" >&2
      exit 2
      ;;
  esac
done

BACKEND_PID=""
FRONTEND_PID=""

cleanup() {
  trap - EXIT INT TERM
  printf '\nStopping NixShield…\n'
  if [[ -n "$BACKEND_PID" ]]; then kill "$BACKEND_PID" 2>/dev/null || true; fi
  if [[ -n "$FRONTEND_PID" ]]; then kill "$FRONTEND_PID" 2>/dev/null || true; fi
  if [[ -n "$BACKEND_PID" ]]; then wait "$BACKEND_PID" 2>/dev/null || true; fi
  if [[ -n "$FRONTEND_PID" ]]; then wait "$FRONTEND_PID" 2>/dev/null || true; fi
  if (( ELEVATED )) && (( EUID != 0 )); then
    # Root-owned SQLite side files would block later unprivileged runs.
    sudo -n chown -R "$(id -u):$(id -g)" "$ROOT/data" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

printf 'NixShield launcher\n'
printf 'Project directory: %s\n\n' "$ROOT"

if ! command -v node >/dev/null 2>&1; then
  printf 'Error: Node.js is not installed. Install Node 20 or newer.\n' >&2
  exit 1
fi

NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
if (( NODE_MAJOR < 20 )); then
  printf 'Error: Node.js 20+ is required (found %s).\n' "$(node --version)" >&2
  exit 1
fi

if [[ ! -d node_modules ]]; then
  printf 'Installing dependencies…\n'
  npm install
fi

if [[ ! -f frontend/dist/index.html ]]; then
  printf 'Building the frontend…\n'
  npm run build
fi

NODE_BIN="$(command -v node)"

printf 'Checking project ports…\n'
free_port "$API_PORT"
free_port "$DASH_PORT"

printf 'Starting API on 127.0.0.1:%s…\n' "$API_PORT"
if (( ELEVATED )); then
  if (( EUID == 0 )); then
    printf 'Already root; starting the API directly.\n'
    (
      cd "$ROOT/backend"
      exec "$NODE_BIN" src/server.js
    ) &
  elif ! command -v sudo >/dev/null 2>&1; then
    printf 'Error: sudo is required for --elevated.\n' >&2
    exit 1
  else
    printf 'Elevated mode: sudo will ask for your password.\n'
    SUDO_FLAGS=(-E)
    if [[ -n "${SUDO_ASKPASS:-}" ]]; then SUDO_FLAGS+=(-A); fi
    (
      cd "$ROOT/backend"
      exec sudo "${SUDO_FLAGS[@]}" "$NODE_BIN" src/server.js
    ) &
  fi
else
  (
    cd "$ROOT/backend"
    exec "$NODE_BIN" src/server.js
  ) &
fi
BACKEND_PID=$!

printf 'Starting dashboard on 127.0.0.1:%s…\n' "$DASH_PORT"
(
  cd "$ROOT/frontend"
  exec ./node_modules/.bin/vite
) &
FRONTEND_PID=$!

printf 'Waiting for both services…\n'
READY=0
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${API_PORT}/api/health" >/dev/null 2>&1 \
    && curl -fsS -o /dev/null "http://127.0.0.1:${DASH_PORT}/" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 1
done

if (( READY == 0 )); then
  printf 'Error: services did not become ready within 30 seconds.\n' >&2
  printf 'Check the output above for port conflicts or startup errors.\n' >&2
  exit 1
fi

printf '\nNixShield is running.\n'
printf '  Dashboard : http://127.0.0.1:%s\n' "$DASH_PORT"
printf '  API health: http://127.0.0.1:%s/api/health\n' "$API_PORT"
printf '  Overview  : http://127.0.0.1:%s/api/audit/overview\n' "$API_PORT"
printf '\nPress Ctrl+C to stop both services.\n\n'

wait "$BACKEND_PID" "$FRONTEND_PID"
