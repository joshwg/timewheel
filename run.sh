#!/usr/bin/env bash
# run.sh: build the server and run it for development on http://localhost:7001
# (all interfaces, so a phone on the LAN can reach it), with its data in
# ./data — outside server/ and bin/ — and settings from ./.env if present
# (see .env.example; any TIMEWHEEL_* setting there overrides these defaults).
#   ./run.sh                 build and run in the foreground (Ctrl-C stops)
#   ./run.sh admin NAME      create an administrator (asks for the password)
set -euo pipefail
cd "$(dirname "$0")"
ROOT=$PWD
mkdir -p bin data
if [[ -f .env ]]; then set -a; source .env; set +a; fi
export TIMEWHEEL_DATA=${TIMEWHEEL_DATA:-data}
export TIMEWHEEL_ADDR=${TIMEWHEEL_ADDR:-0.0.0.0:7001}
export TIMEWHEEL_INSECURE_COOKIES=${TIMEWHEEL_INSECURE_COOKIES:-1}
mkdir -p "$TIMEWHEEL_DATA"

VERSION=$(cat VERSION)
echo "building timewheel $VERSION…"
(cd server && go build -ldflags "-X main.version=$VERSION-dev" -o "$ROOT/bin/timewheel" ./cmd/timewheel)

if [[ "${1:-}" == "admin" ]]; then
  exec bin/timewheel -create-admin "${2:?usage: ./run.sh admin NAME}"
fi
echo $$ > data/.run.pid   # stop.sh reads it here
exec bin/timewheel
