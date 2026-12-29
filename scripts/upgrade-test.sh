#!/usr/bin/env bash
# Upgrade test (mise run test:upgrade), for changes that add or change a migration
# since the newest released tag HEAD contains: that release writes data, this
# tree reads it, then the release starts on the migrated database again, as a
# rollback after a failed upgrade would, and keeps serving reads and writes.
# A release that refuses newer data, on a database this tree moved to a newer
# migration version, is first checked to refuse, then started with
# database.unsafe_allow_newer_schema; else it starts without it.
# SQLite always runs; PostgreSQL too when ANY_SECRETS_TEST_POSTGRES_URL names an
# empty database. The released any-secrets-demo makes the test keys, the token
# issuer and the calls, on its fixed loopback ports. No value, key or ciphertext
# is printed: what a file holds is compared by digest (tools/any-secrets-digest).
# Needs git with the release tags, go, curl and jq.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
repo=$PWD
pg=${ANY_SECRETS_TEST_POSTGRES_URL:-}
die() { echo "upgrade test: $*" >&2; exit 1; }
umask 077

# Tags on HEAD are left out: that is the release under test, not the previous one.
tags=$(git tag --list 'v*' --merged HEAD --no-contains HEAD --sort=-v:refname)
tag=$(grep -m1 -xE 'v[0-9]+\.[0-9]+\.[0-9]+' <<<"$tags") ||
  die "no release tag found; fetch the tags and the full history"

tmp=$(mktemp -d)
server=
stop() {
  # SIGTERM: the demo then stops the server it started.
  [ -z "$server" ] || { kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true; }
  server=
}
cleanup() {
  local code=$?
  stop
  [ "$code" = 0 ] || tail -n 40 "$tmp/serve.log" >&2 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

mkdir "$tmp/src"
git archive "$tag" | tar -x -C "$tmp/src"
same() { diff -rq "$tmp/src/internal/migrations/$1" "$repo/internal/migrations/$1" >/dev/null; }
if same sqlite && same postgres; then
  echo "upgrade test: skipped, no migration added or changed since $tag"
  exit 0
fi

mkdir "$tmp/old" "$tmp/new"
go -C "$tmp/src" build -o "$tmp/old/" ./cmd/any-secrets ./tools/any-secrets-demo
go build -o "$tmp/new/" ./cmd/any-secrets
go build -o "$tmp/digest" ./tools/any-secrets-digest
# The demo starts the server that lies beside it: the released demo drives both.
cp "$tmp/old/any-secrets-demo" "$tmp/new/"
refuses=
if grep -q unsafe_allow_newer_schema "$tmp/src/internal/config/config.go"; then refuses=1; fi

# Neither binary may pick up a config file or setting of the caller.
for v in $(compgen -e | grep '^ANY_SECRETS_' || true); do unset "$v"; done
export HOME=$tmp XDG_CONFIG_HOME=$tmp
cd "$tmp"

start() { # start <old|new>
  "$tmp/$1/any-secrets-demo" serve "$dir" >"$tmp/serve.log" 2>&1 &
  server=$!
  # A call waits for /readyz.
  call secret_search '{}' >/dev/null
  kill -0 "$server" || die "the server exited; are the ports of any-secrets-demo taken?"
}
call() { # call <tool> <json> [file]
  "$tmp/old/any-secrets-demo" call "$dir" "$@" || die "$1 failed"
}
configure() { # configure <jq filter> [jq args]: change the config of the demo
  jq "${@:2}" "$1" "$dir/config.yaml" >"$tmp/config.new"
  mv "$tmp/config.new" "$dir/config.yaml"
}
values() { # values <secret:key>...: the digest of a file the running server fills with them
  local edits
  edits=$(jq -cn '[$ARGS.positional[] | split(":") | {op: "set", path: [.[0] + "-" + .[1]], secret: .[0], key: .[1]}]' --args "$@")
  rm -f "$tmp/values.yaml"
  call file_edit "{\"create\":true,\"content\":\"{}\\n\",\"edits\":$edits}" "$tmp/values.yaml" >/dev/null
  SOPS_AGE_KEY_FILE=$dir/keys/age-team-a.key "$tmp/digest" "$tmp/values.yaml"
}
edit_file() { # edit_file <file> <field>: the running server adds a value to a file written earlier
  local request
  request=$(jq -n --rawfile content "$1" --arg field "$2" \
    '{content: $content, edits: [{op: "set", path: ["app", $field], secret: "database", key: "password"}]}')
  call file_edit "$request" "$1" >/dev/null
}
refs=(database:password database:token rotated:password mail-relay:password)
read_all() { # read_all <name>: <name>.json has what is listed, <name>.sum the digest of the values
  call secret_search '{}' >"$tmp/$1.json"
  values "${refs[@]}" >"$tmp/$1.sum"
  SOPS_AGE_KEY_FILE=$dir/keys/age-team-a.key "$tmp/digest" "$tmp/app.yaml" >/dev/null
}
# Every field the writer answered is still there with its value; a newer reader
# may add fields, an array may not gain or lose entries.
keeps() { # keeps <written.json> <read.json>
  jq -en --slurpfile a "$1" --slurpfile b "$2" '
    def keeps($a; $b):
      if ($a | type) == "object" then ($b | type) == "object" and all($a | keys[]; . as $k | keeps($a[$k]; $b[$k]))
      elif ($a | type) == "array" then ($b | type) == "array" and ($a | length) == ($b | length) and all(range($a | length); . as $i | keeps($a[$i]; $b[$i]))
      else $a == $b end;
    keeps($a[0]; $b[0])' >/dev/null || { diff <(jq -S . "$1") <(jq -S . "$2") >&2 || true; die "data changed: $3"; }
}

version() { # version <tree> <driver>: its newest migration
  local f
  f=$(printf '%s\n' "$1/internal/migrations/$2"/*.sql | tail -n 1)
  f=${f##*/}
  echo "$((10#${f%%_*}))"
}
same_values() { # same_values <name> <message>
  cmp -s "$tmp/written.sum" "$tmp/$1.sum" || die "data changed: $2 (a secret value)"
}

upgrade() { # upgrade <driver> <url>
  dir=$tmp/$1
  "$tmp/old/any-secrets-demo" init "$dir" >/dev/null
  # SQLite keeps the file the demo chose, in its own directory.
  # shellcheck disable=SC2016 # jq variables
  [ "$1" = sqlite ] || configure '.database = {driver: $driver, url: $url}' --arg driver "$1" --arg url "$2"
  echo "== $1: $tag writes"
  start old
  call secret_search '{}' | jq -e '.secrets == []' >/dev/null || die "the $1 database is not empty"
  call secret_generate '{"name":"database","description":"Upgrade test","keys":{"password":{},"token":{"charset":"hex"}}}' >/dev/null
  call secret_generate '{"name":"rotated","keys":{"password":{}}}' >/dev/null
  call secret_regenerate '{"name":"rotated","keys":["password"]}' >/dev/null
  call secret_generate '{"name":"dropped","keys":{"password":{}}}' >/dev/null
  call secret_delete '{"name":"dropped"}' >/dev/null
  printf 'tenants:\n  team-a:\n    mail-relay:\n      description: Placeholder login\n      keys:\n        password: not-a-real-password\n' >"$dir/tenants.yaml"
  for _ in $(seq 1 30); do
    call secret_search '{}' >"$tmp/search.json"
    ! jq -e 'any(.secrets[]; .name == "mail-relay")' "$tmp/search.json" >/dev/null || break
    sleep 1
  done
  rm -f "$tmp/app.yaml"
  call file_edit '{"create":true,"content":"app: {}\n","edits":[{"op":"set","path":["app","password"],"secret":"database","key":"password"}]}' "$tmp/app.yaml" >/dev/null
  read_all written
  jq -e '[.secrets[].name] | sort == ["database", "mail-relay", "rotated"]' "$tmp/written.json" >/dev/null ||
    die "not everything was written"
  stop

  echo "== $1: this tree reads"
  start new
  read_all upgraded
  keeps "$tmp/written.json" "$tmp/upgraded.json" "this tree lists $tag data differently"
  same_values upgraded "this tree reads $tag data differently"
  edit_file "$tmp/app.yaml" upgraded
  stop

  echo "== $1: $tag starts on the migrated database"
  if [ -n "$refuses" ] && [ "$(version "$repo" "$1")" -gt "$(version "$tmp/src" "$1")" ]; then
    local code=0
    timeout 60 "$tmp/old/any-secrets" serve --config "$dir/config.yaml" >"$tmp/serve.log" 2>&1 || code=$?
    [ "$code" != 0 ] && [ "$code" != 124 ] || die "$tag opened newer data without the flag"
    grep -q 'newer than version' "$tmp/serve.log" || die "$tag failed for another reason than the newer schema"
    configure '.database.unsafe_allow_newer_schema = true'
  fi
  start old
  read_all rolled-back
  keeps "$tmp/written.json" "$tmp/rolled-back.json" "$tag lists differently after the upgrade"
  same_values rolled-back "$tag reads differently after the upgrade"
  edit_file "$tmp/app.yaml" rolledBack
  call secret_generate '{"name":"after-rollback","keys":{"password":{}}}' >/dev/null
  call secret_regenerate '{"name":"rotated","keys":["password"]}' >/dev/null
  call secret_search '{}' | jq -e 'any(.secrets[]; .name == "after-rollback")' >/dev/null ||
    die "the secret written after the rollback is missing"
  values after-rollback:password >/dev/null
  [ "$(values "${refs[@]}")" != "$(cat "$tmp/written.sum")" ] || die "the regenerate after the rollback was lost"
  stop
  echo "upgrade test: ok on $1 from $tag"
}

upgrade sqlite ""
if [ -n "$pg" ]; then upgrade postgres "$pg"; fi
