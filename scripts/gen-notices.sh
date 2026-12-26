#!/usr/bin/env bash
# Generates THIRD_PARTY_NOTICES/ for the release archives: the license text of every
# Go module linked into the binary (go-licenses). Usage: scripts/gen-notices.sh [OUTDIR]
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:-THIRD_PARTY_NOTICES}
rm -rf "$out"
# segmentio/asm is MIT-0, which go-licenses does not detect.
GOOS=linux go-licenses save ./cmd/... --ignore github.com/segmentio/asm --save_path="$out"
test -n "$(find "$out" -type f -name 'LICENSE*' | head -n 1)" || { echo "no Go module licenses generated" >&2; exit 1; }
printf 'Third-party notices for any-secrets.\n\nEach directory holds the license texts of a Go module linked into the binary.\n' >"$out/README.txt"
