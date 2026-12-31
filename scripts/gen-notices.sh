#!/usr/bin/env bash
# Generates THIRD_PARTY_NOTICES/ for the release archives: the license text of every
# Go module linked into the binary (go-licenses). Usage: scripts/gen-notices.sh [OUTDIR]
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:-THIRD_PARTY_NOTICES}
rm -rf "$out"
# License files go-licenses does not detect (see the licenses task in mise.toml).
# segmentio/asm is MIT-0; the others are linked into the binary and copied below.
undetected=(github.com/cyberphone/json-canonicalization github.com/in-toto/attestation github.com/in-toto/in-toto-golang)
GOOS=linux go-licenses save ./cmd/... --ignore github.com/segmentio/asm "${undetected[@]/#/--ignore=}" --save_path="$out"
for m in "${undetected[@]}"; do
  mkdir -p "$out/$m"
  cp "$(go list -m -f '{{.Dir}}' "$m")/LICENSE" "$out/$m/LICENSE"
done
test -n "$(find "$out" -type f -name 'LICENSE*' | head -n 1)" || { echo "no Go module licenses generated" >&2; exit 1; }
printf 'Third-party notices for any-secrets.\n\nEach directory holds the license texts of a Go module linked into the binary.\n' >"$out/README.txt"
