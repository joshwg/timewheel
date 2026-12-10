#!/usr/bin/env bash
# test.sh: vet and test the server, and type-check the app if its
# dependencies are installed.
set -euo pipefail
cd "$(dirname "$0")"
(cd server && go vet ./... && go test ./...)
if [[ -d app/node_modules ]]; then
  (cd app && npx tsc --noEmit && echo "app: types ok")
fi
