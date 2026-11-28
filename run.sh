#!/bin/bash
# One command to run everything:  ./run.sh
#   1. creates the Python virtual environment (.venv) and installs requirements, first time only
#   2. generates the labelled lab recordings and runs the evaluation, first time only
#   3. starts the dashboard server and opens it in your browser
# Nothing here needs sudo or changes network settings.
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -x .venv/bin/python ]; then
  echo "Creating the virtual environment (first run only) ..."
  python3 -m venv .venv
  .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q -r requirements.txt
fi

if [ ! -f results/evaluation.json ] || [ ! -f recordings/synthetic/manifest.json ]; then
  echo "Generating the lab recordings and running the evaluation (about 3 minutes, first run only) ..."
  .venv/bin/python -m evaluation.run_eval
fi

PORT="${PORT:-5050}"
echo "Dashboard: http://127.0.0.1:$PORT   (press Ctrl+C to stop)"
( sleep 1.5 && open "http://127.0.0.1:$PORT" ) >/dev/null 2>&1 &
exec .venv/bin/python -u -m server --port "$PORT"
