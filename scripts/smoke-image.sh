#!/usr/bin/env bash
# Container smoke test: the image runs version, and serve without an issuer is a
# config error. SMOKE_SERVE=false skips the second part.
# Usage: scripts/smoke-image.sh IMAGE
set -euo pipefail

image=${1:?usage: smoke-image.sh IMAGE}

docker run --rm "$image" version | grep '^any-secrets ' || { echo "version did not run" >&2; exit 1; }

if [ "${SMOKE_SERVE:-true}" = true ]; then
  code=0
  out=$(docker run --rm "$image" serve 2>&1) || code=$?
  printf '%s\n' "$out"
  [ "$code" = 78 ] || { echo "serve without an issuer exited $code, want 78" >&2; exit 1; }
  grep -q 'auth\.oidc\.issuer' <<<"$out" || { echo "serve did not name auth.oidc.issuer" >&2; exit 1; }
fi
echo "smoke ok: $image"
