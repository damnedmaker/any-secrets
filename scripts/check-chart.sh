#!/usr/bin/env bash
# Chart check: exactly one chart, lint and template pass, the dict renders one
# Secret and its values reach no other object, and bad values are refused.
# Needs helm only (no cluster).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

chart=charts/any-secrets
dict=$chart/ci/dict-values.yaml
marker='dict-marker-not-a-real-password'
# The least the chart renders with.
base="--set keys.secretName=any-secrets-keys --set secretEnv.databaseUrl.secretName=any-secrets-db"

die() { echo "$*" >&2; exit 1; }
render() { helm template rel $chart "$@"; }
secrets() { grep -c '^kind: Secret$' <<<"$1" || true; }

n=$(git ls-files | grep -Ec '(^|/)Chart\.yaml$' || true)
[ "$n" = 1 ] || die "want exactly one chart, found $n"

# shellcheck disable=SC2086
helm lint --strict $chart $base
helm lint --strict $chart -f $dict

# shellcheck disable=SC2086
plain=$(render $base)
[ "$(secrets "$plain")" = 0 ] || die "default values render a Secret"

full=$(render -f $dict)
[ "$(secrets "$full")" = 1 ] || die "dict values must render exactly one Secret"
blob=$(sed -n 's/^  tenants\.yaml: //p' <<<"$full")
[ -n "$blob" ] || die "the Secret has no tenants.yaml"
base64 --decode <<<"$blob" | grep -q "$marker" || die "the marker is not in the decoded tenants.yaml"
others=$(awk '
  function flush() { if (doc !~ /\nkind: Secret\n/) printf "%s", doc; doc = "" }
  /^---$/ { flush(); next }
  { doc = doc "\n" $0 }
  END { flush() }
' <<<"$full")
grep -q '^kind: Deployment$' <<<"$others" || die "no Deployment rendered"
for leak in "$marker" "$(printf '%s' "$marker" | base64)" "$blob"; do
  ! grep -qF -- "$leak" <<<"$others" || die "a dict value is in an object other than the Secret"
done

for out in "$plain" "$full"; do
  ! grep -E '^ +checksum/' <<<"$out" | grep -qv 'checksum/config:' || die "a checksum annotation other than checksum/config"
done

# shellcheck disable=SC2086
newer=$(render $base --set database.unsafeAllowNewerSchema=true)
[ "$(grep -c 'name: ANY_SECRETS_DATABASE__UNSAFE_ALLOW_NEWER_SCHEMA' <<<"$newer")" = 2 ] ||
  die "unsafeAllowNewerSchema must reach the server and the migrate initContainer"

existing=$(render -f $dict --set tenantSecrets.tenants=null --set tenantSecrets.existingSecret=my-dict)
[ "$(secrets "$existing")" = 0 ] || die "existingSecret renders a Secret"
grep -q 'secretName: my-dict$' <<<"$existing" || die "existingSecret is not mounted"
grep -q 'mountPath: /etc/any-secrets/dict$' <<<"$existing" || die "existingSecret is not mounted"

must_fail() {
  if render -f $dict "$@" >/dev/null 2>&1; then
    die "expected failure: $*"
  fi
}
password=tenantSecrets.tenants.team-a.mail-relay.keys.password
must_fail --set tenantSecrets.existingSecret=my-dict
must_fail --set $password=12345
render -f $dict --set-string $password=12345 >/dev/null || die "a quoted number is refused"
must_fail --set unknown=1
echo "chart ok"
