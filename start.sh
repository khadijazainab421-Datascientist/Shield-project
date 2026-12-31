#!/usr/bin/env bash
# Start the whole development environment in one terminal, and stop it with Ctrl+C:
# PostgreSQL, Redis, the API, the worker, beat, and the console.
#
#   ./start.sh
#
# Data is kept between runs (backend/.dev-data). Not for production: see docs/runbook.md.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1

python=./.venv/bin/python
celery=(./.venv/bin/celery -A app.worker.celery_app:celery_app)
logs=backend/.dev-data/logs
names=()
pids=()

fail() { echo "ERROR: $*" >&2; exit 1; }
port_in_use() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

[ -x backend/.venv/bin/python ] || fail "backend/.venv is missing. Follow the Quick start in README.md once."
for port in 8000 3000; do
  port_in_use "$port" && fail "Port $port is in use. Stop the terminals that still run the app (Ctrl+C), then try again."
done

stop() {
  trap '' INT TERM HUP
  echo
  echo "Stopping..."
  # Each process leads its own group, so that its children stop with it.
  for pid in "${pids[@]}"; do kill -TERM -- "-$pid" 2>/dev/null; done
  for _ in $(seq 40); do
    alive=0
    for pid in "${pids[@]}"; do kill -0 -- "-$pid" 2>/dev/null && alive=1; done
    [ "$alive" = 0 ] && break
    sleep 0.25
  done
  for pid in "${pids[@]}"; do kill -KILL -- "-$pid" 2>/dev/null; done
  (cd backend && "$python" tools/dev_services.py down)
}
trap stop EXIT
trap 'exit 130' INT TERM HUP

run() { # name, directory, command...
  local name=$1 directory=$2
  shift 2
  (cd "$directory" && exec setsid "$@") >"$logs/$name.log" 2>&1 &
  names+=("$name")
  pids+=("$!")
}

mkdir -p "$logs"
# Install what a `git pull` added, and nothing when the lists have not changed.
installed=backend/.venv/.requirements-installed
if ! cmp -s backend/requirements.txt "$installed"; then
  echo "Installing the backend requirements..."
  (cd backend && "$python" -m pip install -q -r requirements.txt) || fail "The backend requirements could not be installed."
  cp backend/requirements.txt "$installed"
fi
if [ ! -d frontend/node_modules ] || [ frontend/package-lock.json -nt frontend/node_modules/.package-lock.json ]; then
  echo "Installing the frontend packages..."
  (cd frontend && npm ci --no-audit --no-fund) || fail "The frontend packages could not be installed."
fi

echo "Starting PostgreSQL and Redis..."
(cd backend && "$python" tools/dev_services.py up) >"$logs/services.log" 2>&1 || {
  tail -n 20 "$logs/services.log" >&2
  fail "PostgreSQL or Redis did not start."
}
echo "Starting the application..."
run api backend ./.venv/bin/uvicorn app.main:app --port 8000 --timeout-keep-alive 65
run worker backend "${celery[@]}" worker -Q scans,maintenance,reports,ai --concurrency 1
run beat backend "${celery[@]}" beat --pidfile= -s .dev-data/beat-schedule
run console frontend npm run dev

ready=0
while true; do
  for index in "${!pids[@]}"; do
    if ! kill -0 "${pids[$index]}" 2>/dev/null; then
      tail -n 25 "$logs/${names[$index]}.log" >&2
      fail "'${names[$index]}' stopped. Its full log is $logs/${names[$index]}.log"
    fi
  done
  if [ "$ready" = 0 ] && port_in_use 8000 && port_in_use 3000; then
    ready=1
    echo
    echo "Ready:  http://localhost:3000"
    echo "Keep this terminal open. Press Ctrl+C to stop. Logs: $logs"
  fi
  sleep 1
done
