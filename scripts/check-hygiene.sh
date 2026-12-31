#!/usr/bin/env bash
# Project hygiene gate: no URL host outside example domains, loopback and a short
# list of public sites; no registry or repository path besides this project's;
# nothing that looks like a real key or fingerprint and no directory named
# secrets; every action is pinned by SHA.
# Usage: scripts/check-hygiene.sh (from anywhere inside the repo)
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
fail=0
bad() { echo "hygiene: $*" >&2; fail=1; }

# Hosts in tracked text files. github.com and the registries are limited to the
# owner paths this project uses; Go module paths in .go, go.mod and go.sum are
# covered by the licenses job.
public='www\.apache\.org|www\.w3\.org|token\.actions\.githubusercontent\.com' # token.actions: the signing issuer in README
allowed_paths='github\.com/(damnedmaker/(any-secrets|any-rag|any-sdd|any-skills|any-agents-session-operator|any-agents-matrix-connector)|szymonrychu/any-secrets|getsops/sops|gitleaks/gitleaks|google/go-licenses|segmentio/asm|cyberphone/json-canonicalization|in-toto/(attestation|in-toto-golang))|ghcr\.io/szymonrychu/(any-secrets|charts)|ghcr\.io/damnedmaker/(any-secrets|charts)|ghcr\.io/dexidp/dex|docker\.io/example/|gcr\.io/distroless/'
# The selfupdate test data is a real signature with its trust root.
scan() { git ls-files -z -- . ':!*_test.go' ':!internal/selfupdate/testdata/*' "$@" | xargs -0 grep -IhoE "$pat" | sort -u; }
host_of() { sed -E 's#^https?://##; s#[/?\#].*##; s#.*@##; s#[^A-Za-z0-9.-].*##'; }
pat='https?://[^][[:space:]"'"'"'<>()`]+'
for h in $(scan | host_of | sort -u); do
  case $h in
    localhost | 127.0.0.1 | 0.0.0.0 | example.com | *.example.com | example.test | *.example.test | *.invalid | github.com | api.github.com | codeload.github.com | ghcr.io | docker.io | gcr.io) ;;
    *) printf '%s\n' "$h" | grep -qxE "$public" || bad "host $h is neither an example domain nor an allowed public site" ;;
  esac
done
pat='(ghcr\.io|docker\.io|quay\.io|gcr\.io|public\.ecr\.aws|registry[A-Za-z0-9.-]*\.[a-z]+|github\.com)/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)?'
for r in $(scan ':!*.go' ':!go.mod' ':!go.sum'); do
  printf '%s\n' "$r" | grep -qE "^($allowed_paths)" || bad "reference $r is not an allowed registry or owner path"
done

# Only file names are printed, never the match.
keys='[0-9A-F]{40}|AGE-SECRET-KEY-1[0-9A-Z]{58}|age1[0-9a-z]{58}'
found=$(git grep -IlE "$keys" || true)
[ -z "$found" ] || bad "what looks like a fingerprint or an age key in: $found"

named=$(git ls-files | grep -E '(^|/)secrets(/|$)' || true)
[ -z "$named" ] || bad "path part named secrets: $named"

unpinned=$(grep -hE '^\s*-?\s*uses:' .github/workflows/*.yml | grep -vE '@[0-9a-f]{40}( |$)' || true)
[ -z "$unpinned" ] || bad "actions not pinned by SHA: $unpinned"

[ "$fail" = 0 ] && echo "hygiene ok"
exit "$fail"
