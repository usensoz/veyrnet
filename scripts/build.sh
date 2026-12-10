#!/usr/bin/env bash
set -euo pipefail
for target in linux-amd64 linux-arm64 windows-amd64; do
  CGO_ENABLED=0 GOOS=${target%-*} GOARCH=${target#*-} go build -trimpath -o "dist/$target/" ./cmd/...
done
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags '-H windowsgui' \
  -o dist/windows-amd64/veyrnet-gui.exe ./cmd/veyrnet-gui
