#!/usr/bin/env bash
# build.sh: build the server for a Linux host and package it with its
# deployment files in dist/timewheel-VERSION-linux-ARCH.tar.gz.
#   ./build.sh            amd64
#   ./build.sh arm64      e.g. a Graviton EC2 or a Raspberry Pi
set -euo pipefail
cd "$(dirname "$0")"
ARCH=${1:-amd64}
VERSION=$(cat VERSION)
COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
OUT=dist/timewheel-$VERSION-linux-$ARCH
rm -rf "$OUT" && mkdir -p "$OUT"
(cd server && CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -trimpath \
  -ldflags "-s -w -X main.version=$VERSION+$COMMIT" -o "../$OUT/timewheel" ./cmd/timewheel)
cp server/deploy/* "$OUT/"
tar -C dist -czf "$OUT.tar.gz" "$(basename "$OUT")"
echo "built $OUT.tar.gz"
