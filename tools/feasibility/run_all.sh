#!/usr/bin/env bash
# Run the three feasibility spikes. Development-only; not application code.
#
#   ./run_all.sh                      create ./.venv and run every spike
#   FEAS_VENV=/path/to/venv ./run_all.sh   use an existing environment
#   ./run_all.sh --keep               keep the temporary working directories
set -euo pipefail
cd "$(dirname "$0")"

VENV="${FEAS_VENV:-.venv}"
python3 -m venv "$VENV"
"$VENV/bin/python" -m pip install --quiet --upgrade pip
"$VENV/bin/python" -m pip install --quiet -r requirements.txt

status=0
for script in test_postgres.py test_celery.py test_redis.py; do
  echo
  echo "=== $script ==="
  "$VENV/bin/python" "$script" || status=1
done
exit "$status"
