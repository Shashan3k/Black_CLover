#!/usr/bin/env bash
set -euo pipefail
# Give each service and its children a separate process group for cleanup.
set -m

cd -- "$(dirname -- "$0")"
project=$PWD
python="$project/.venv/bin/python"

if [[ ! -x "$python" ]]; then
    echo 'Create .venv and install the backend dependencies as shown in README.md.' >&2
    exit 1
fi
if [[ ! -x frontend/node_modules/.bin/vite ]]; then
    echo 'Run npm ci in frontend before starting the dashboard.' >&2
    exit 1
fi
command -v npm >/dev/null

backend_pid=''
frontend_pid=''
cleanup() {
    trap '' INT TERM
    local pid
    for pid in "$frontend_pid" "$backend_pid"; do
        if [[ -n "$pid" ]]; then
            kill -TERM -- "-$pid" 2>/dev/null || true
        fi
    done
    wait || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

export MCP_TRANSPORT=stdio
"$python" -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 --timeout-graceful-shutdown 5 &
backend_pid=$!
(
    cd frontend
    exec npm run dev
) &
frontend_pid=$!

printf 'Dashboard  http://localhost:5173\nPress Ctrl+C to stop both services.\n'
wait -n "$backend_pid" "$frontend_pid"
