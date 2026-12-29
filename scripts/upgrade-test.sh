#!/usr/bin/env bash
# Upgrade test (mise run test:upgrade), when a migration was added or changed since
# the previous release: it writes, this tree reads, it starts again as a rollback.
# SQLite, and PostgreSQL with ANY_SECRETS_TEST_POSTGRES_URL (an empty database).
# Needs git with the release tags, go and jq. No value or key is printed.
set -euo pipefail
{ set +x; } 2>/dev/null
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
go -C "$tmp/src" build -o "$tmp/old/" ./cmd/any-secrets
# 0.1.0 has no demo: then the one of this tree drives the released server.
demo_tree=$repo
[ ! -d "$tmp/src/tools/any-secrets-demo" ] || demo_tree=$tmp/src
go -C "$demo_tree" build -o "$tmp/old/" ./tools/any-secrets-demo
go build -o "$tmp/new/" ./cmd/any-secrets
go build -o "$tmp/same" ./tools/any-secrets-same
# The demo starts the server that lies beside it.
cp "$tmp/old/any-secrets-demo" "$tmp/new/"
# A release without the links listener rejects its keys as unknown.
links=1
grep -q links_url "$tmp/src/internal/config/config.go" || links=
refuses=
if grep -q unsafe_allow_newer_schema "$tmp/src/internal/config/config.go"; then refuses=1; fi

# Neither binary may pick up a config file or setting of the caller.
for v in $(compgen -e | grep '^ANY_SECRETS_' || true); do unset "$v"; done
export HOME=$tmp XDG_CONFIG_HOME=$tmp
cd "$tmp"

start() { # start <old|new>
  # shellcheck disable=SC2016 # jq variable
  if [ -z "$links" ]; then
    case $1 in
      old) configure 'del(.server.links_listen, .server.links_url)' ;;
      new) configure '.server += $links' --argjson links "$links_config" ;;
    esac
  fi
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
values() { # values <file> <secret:key>...: a file the running server fills with them
  local out=$1 edits
  shift
  edits=$(jq -cn '[$ARGS.positional[] | split(":") | {op: "set", path: [.[0] + "-" + .[1]], secret: .[0], key: .[1]}]' --args "$@")
  rm -f "$out"
  call file_edit "{\"create\":true,\"content\":\"{}\\n\",\"edits\":$edits}" "$out" >/dev/null
}
same() { # same <file> <file>: exit 0 same values, 1 others, 2 no answer
  "$tmp/same" "$dir/keys/age-team-a.key" "$tmp/pgp.asc" "$1" "$2"
}
edit_file() { # edit_file <file> <field>: the running server adds a value to a file written earlier
  local request
  request=$(jq -n --rawfile content "$1" --arg field "$2" \
    '{content: $content, edits: [{op: "set", path: ["app", $field], secret: "database", key: "password"}]}')
  call file_edit "$request" "$1" >/dev/null
}
app_holds() { # app_holds <field>...: app.yaml holds exactly these, each the database password
  local edits
  edits=$(jq -cn '[$ARGS.positional[] | {op: "set", path: ["app", .], secret: "database", key: "password"}]' --args "$@")
  rm -f "$tmp/expected.yaml"
  call file_edit "{\"create\":true,\"content\":\"app: {}\\n\",\"edits\":$edits}" "$tmp/expected.yaml" >/dev/null
  same "$tmp/expected.yaml" "$tmp/app.yaml" || die "app.yaml does not hold $*"
}
refs=(database:password database:token rotated:password mail-relay:password)
read_all() { # read_all <name>: <name>.json has what is listed, <name>.yaml the values
  call secret_search '{}' >"$tmp/$1.json"
  values "$tmp/$1.yaml" "${refs[@]}"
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
  same "$tmp/written.yaml" "$tmp/$1.yaml" || die "data changed: $2 (a secret value)"
}

upgrade() { # upgrade <driver> <url>
  dir=$tmp/$1
  "$tmp/old/any-secrets-demo" init "$dir" >/dev/null
  # SQLite keeps the file the demo chose, in its own directory.
  # shellcheck disable=SC2016 # jq variables
  [ "$1" = sqlite ] || configure '.database = {driver: $driver, url: $url}' --arg driver "$1" --arg url "$2"
  links_config=$(jq -c '.server | {links_listen, links_url}' "$dir/config.yaml")
  jq -r '.sops.pgp_public_keys[0]' "$dir/config.yaml" >"$tmp/pgp.asc"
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
  app_holds password
  jq -e '[.secrets[].name] | sort == ["database", "mail-relay", "rotated"]' "$tmp/written.json" >/dev/null ||
    die "not everything was written"
  stop

  echo "== $1: this tree reads"
  start new
  read_all upgraded
  keeps "$tmp/written.json" "$tmp/upgraded.json" "this tree lists $tag data differently"
  same_values upgraded "this tree reads $tag data differently"
  app_holds password
  edit_file "$tmp/app.yaml" upgraded
  app_holds password upgraded
  stop

  echo "== $1: $tag starts on the migrated database"
  local newest released
  newest=$(version "$repo" "$1")
  released=$(version "$tmp/src" "$1")
  if [ -n "$refuses" ] && [ "$newest" -gt "$released" ]; then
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
  app_holds password upgraded
  edit_file "$tmp/app.yaml" rolledBack
  app_holds password upgraded rolledBack
  call secret_generate '{"name":"after-rollback","keys":{"password":{}}}' >/dev/null
  call secret_regenerate '{"name":"rotated","keys":["password"]}' >/dev/null
  call secret_search '{}' | jq -e 'any(.secrets[]; .name == "after-rollback")' >/dev/null ||
    die "the secret written after the rollback is missing"
  values "$tmp/after.yaml" after-rollback:password
  values "$tmp/final.yaml" "${refs[@]}"
  local differ=0
  same "$tmp/written.yaml" "$tmp/final.yaml" || differ=$?
  [ "$differ" = 1 ] || die "the regenerate after the rollback was lost (same exit $differ)"
  stop
  echo "upgrade test: ok on $1 from $tag"
}

upgrade sqlite ""
if [ -n "$pg" ]; then upgrade postgres "$pg"; fi
