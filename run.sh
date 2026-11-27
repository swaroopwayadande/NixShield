#!/usr/bin/env bash
# NixShield — start the complete local application with one command.
# Starts the loopback API on 127.0.0.1:4780 and the Vite dashboard on
# 127.0.0.1:5173, then waits until both are ready.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

BACKEND_PID=""
FRONTEND_PID=""

cleanup() {
  trap - EXIT INT TERM
  printf '\nStopping NixShield…\n'
  if [[ -n "$BACKEND_PID" ]]; then kill "$BACKEND_PID" 2>/dev/null || true; fi
  if [[ -n "$FRONTEND_PID" ]]; then kill "$FRONTEND_PID" 2>/dev/null || true; fi
  if [[ -n "$BACKEND_PID" ]]; then wait "$BACKEND_PID" 2>/dev/null || true; fi
  if [[ -n "$FRONTEND_PID" ]]; then wait "$FRONTEND_PID" 2>/dev/null || true; fi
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

printf 'Starting API on 127.0.0.1:4780…\n'
(
  cd "$ROOT/backend"
  exec node src/server.js
) &
BACKEND_PID=$!

printf 'Starting dashboard on 127.0.0.1:5173…\n'
(
  cd "$ROOT/frontend"
  exec ./node_modules/.bin/vite
) &
FRONTEND_PID=$!

printf 'Waiting for both services…\n'
READY=0
for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:4780/api/health >/dev/null 2>&1 \
    && curl -fsS -o /dev/null http://127.0.0.1:5173/ >/dev/null 2>&1; then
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
printf '  Dashboard : http://127.0.0.1:5173\n'
printf '  API health: http://127.0.0.1:4780/api/health\n'
printf '  Overview  : http://127.0.0.1:4780/api/audit/overview\n'
printf '\nPress Ctrl+C to stop both services.\n\n'

wait "$BACKEND_PID" "$FRONTEND_PID"
