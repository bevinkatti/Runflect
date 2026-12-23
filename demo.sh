#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

API_PORT="${RUNFLECT_API_PORT:-8765}"
WEB_PORT="${RUNFLECT_WEB_PORT_UI:-3000}"

if [[ -x "$REPO_ROOT/.venv/bin/python" ]]; then
  PYTHON="$REPO_ROOT/.venv/bin/python"
elif [[ -x "$REPO_ROOT/.venv/Scripts/python.exe" ]]; then
  PYTHON="$REPO_ROOT/.venv/Scripts/python.exe"
else
  PYTHON="$(command -v python3 || command -v python)"
fi

export PYTHONPATH="$REPO_ROOT/src${PYTHONPATH:+:$PYTHONPATH}"

DATA_DIR="$REPO_ROOT/.runflect"
mkdir -p "$DATA_DIR"

export RUNFLECT_DB="$DATA_DIR/traces.sqlite3"
export RUNFLECT_BENCH_REPORT="$DATA_DIR/bench-report.json"
export RUNFLECT_BENCH_COMPARISON="$DATA_DIR/bench-comparison.json"
export RUNFLECT_SUPPLY_CHAIN_REPORT="$DATA_DIR/supply-chain-report.json"
export RUNFLECT_SECURITY_REPORT="$DATA_DIR/security-report.json"
export RUNFLECT_WEB_API_PORT="$API_PORT"
export NEXT_PUBLIC_RUNFLECT_API_URL="http://127.0.0.1:$API_PORT"

echo "Using Python: $PYTHON"
echo "PYTHONPATH:   $PYTHONPATH"

if [[ ! -f "$RUNFLECT_DB" ]]; then
  echo "Seeding local trace and policy database..."
  "$PYTHON" "$REPO_ROOT/examples/quickstart.py"
  "$PYTHON" "$REPO_ROOT/examples/policy_quickstart.py"
fi

if [[ ! -f "$RUNFLECT_BENCH_REPORT" ]]; then
  echo "Generating Bench report..."
  "$PYTHON" -m runflect bench run --output "$RUNFLECT_BENCH_REPORT" --repetitions 5 --warmup 1
fi

if [[ ! -f "$RUNFLECT_SUPPLY_CHAIN_REPORT" ]]; then
  echo "Generating Supply Chain scan report..."
  "$PYTHON" -m runflect supply-chain scan "$REPO_ROOT" --output "$RUNFLECT_SUPPLY_CHAIN_REPORT"
fi

if [[ ! -f "$RUNFLECT_SECURITY_REPORT" ]]; then
  echo "Generating Security simulation report..."
  "$PYTHON" -m runflect security run \
    --suite "$REPO_ROOT/examples/security/core-v1.json" \
    --db "$RUNFLECT_DB" \
    --output "$RUNFLECT_SECURITY_REPORT"
fi

if [[ ! -d "$REPO_ROOT/web/node_modules" ]]; then
  echo "Error: web/node_modules not found. Run 'cd web && npm ci' first." >&2
  exit 1
fi

API_PID=""
WEB_PID=""

cleanup() {
  echo ""
  echo "Stopping Runflect demo services..."
  [[ -n "$WEB_PID" ]] && kill "$WEB_PID" 2>/dev/null || true
  [[ -n "$API_PID" ]] && kill "$API_PID" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup INT TERM EXIT

echo "Starting Runflect API on http://127.0.0.1:$API_PORT ..."
"$PYTHON" -m runflect.web_cli &
API_PID=$!

echo "Starting Runflect Web on http://127.0.0.1:$WEB_PORT ..."
(cd "$REPO_ROOT/web" && npm run dev -- --hostname 127.0.0.1 --port "$WEB_PORT") &
WEB_PID=$!

echo ""
echo "Runflect demo is starting:"
echo "  Landing:   http://127.0.0.1:$WEB_PORT"
echo "  Dashboard: http://127.0.0.1:$WEB_PORT/dashboard"
echo "  API:       http://127.0.0.1:$API_PORT/api/health"
echo "Press Ctrl+C to stop both services."
echo ""

wait -n "$API_PID" "$WEB_PID"
