#!/usr/bin/env bash
# stop.sh: stop a development server started by run.sh in another terminal.
set -euo pipefail
cd "$(dirname "$0")"
if [[ -f data/.run.pid ]] && kill "$(cat data/.run.pid)" 2>/dev/null; then
  echo "stopped"
else
  echo "not running"
fi
rm -f data/.run.pid
