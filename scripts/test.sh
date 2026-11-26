#!/usr/bin/env bash
# Runs every HCG UEM Go check. Used locally and in CI.
set -euo pipefail
cd "$(dirname "$0")/.."
unformatted=$(gofmt -l .)
if [ -n "$unformatted" ]; then echo "gofmt needed:"; echo "$unformatted"; exit 1; fi
go vet ./...
go test -race -count=1 ./...
if command -v node >/dev/null; then node --check console/static/app.js; fi
echo "all checks passed"
