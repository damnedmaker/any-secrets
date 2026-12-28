#!/usr/bin/env bash
# Writes the terminal pictures of the docs (docs/images/*.svg): runs the commands
# of the numbered path against a throwaway instance on loopback with invented
# data, draws each command with its output as SVG and copies the same text into
# the ```text block under every Markdown reference to the picture. It runs with
# an empty HOME and no ANY_* settings from outside.
# ANY_DOCS_DENYLIST may name a file of words that must not be pictured.
# Usage: scripts/screenshots.sh <directory of the binaries> | --list
set -euo pipefail
shopt -s inherit_errexit
names=(local-file agent known-value audit)
if [ "${1:-}" = --list ]; then
  printf 'docs/images/%s.svg\n' "${names[@]}"
  exit
fi
bin=$(cd "$1" && pwd)
cd "$(dirname "$0")/.."
repo=$PWD
deny=${ANY_DOCS_DENYLIST:-}
if [ -n "$deny" ]; then
  [ -s "$deny" ] || { echo "screenshots: ANY_DOCS_DENYLIST is empty or missing" >&2; exit 1; }
  deny=$(realpath "$deny")
else
  echo "screenshots: ANY_DOCS_DENYLIST not set, word search skipped" >&2
fi

work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; wait; rm -rf "$work"' EXIT
for v in $(compgen -e); do
  case $v in ANY_* | XDG_*) unset "$v" ;; esac
done
mkdir -p "$work/home/demo" "$work/out"
export HOME=$work/home PATH="$bin:$PATH" LC_ALL=C
cd "$HOME/demo"

# shot <name> <command>: run the command, keep it and its output, draw both.
shot() {
  local out text cols rows y=30 line color
  out=$(eval "$2" | expand)
  [ -n "$out" ] || { echo "screenshots: $1 printed nothing" >&2; exit 1; }
  text="\$ $2"$'\n'"$out"
  if [ -n "$deny" ] && grep -qiF -f "$deny" <<<"$text"; then
    echo "screenshots: a denied word is in $1" >&2
    exit 1
  fi
  printf '%s\n' "$text" >"$work/out/$1.txt"
  cols=$(awk '{if (length > n) n = length} END {print n}' <<<"$text")
  rows=$(wc -l <<<"$text")
  {
    printf '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" font-family="ui-monospace, Menlo, Consolas, monospace" font-size="14">\n' \
      $((cols * 9 + 32)) $((rows * 20 + 24))
    printf '<rect width="100%%" height="100%%" rx="8" fill="#0a0f10"/>\n'
    color='#9ccfd6'
    while IFS= read -r line; do
      line=$(sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g' <<<"$line")
      printf '<text x="16" y="%d" fill="%s" xml:space="preserve">%s</text>\n' "$y" "$color" "$line"
      y=$((y + 20))
      # A command ends on its first line without a trailing backslash or pipe.
      [[ $line == *\\ || $line == *\| ]] || color='#dde7e9'
    done <<<"$text"
    echo '</svg>'
  } >"$work/out/$1.svg"
  [ "$(wc -c <"$work/out/$1.svg")" -le 300000 ] || { echo "screenshots: $1 is over 300 kB" >&2; exit 1; }
}

# A server already there would take the calls in place of ours.
for port in 7894 7895 7896; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "screenshots: port $port is in use" >&2
    exit 1
  fi
done
any-secrets-demo init try >/dev/null
any-secrets-demo serve try 2>try/server.log &

any-secrets-demo call try secret_generate '{"name":"demo-database","keys":{"password":{}}}' >/dev/null
any-secrets-demo call try file_edit '{"create":true,"content":"app:\n  name: demo\n","edits":[{"op":"set","path":["app","password"],"secret":"demo-database","key":"password"}]}' try/app.yaml >/dev/null
shot local-file "grep 'password: ENC' try/app.yaml | cut -c1-44"

# The one MCP call shown: the link an agent gets. The token is cut out.
shot agent "any-secrets-demo call try file_edit '{\"edits\":[{\"op\":\"set\",\"path\":[\"app\",\"secondPassword\"],\"secret\":\"demo-database\",\"key\":\"password\"}]}' |
  sed 's#/files/[^ ]*#/files/...#'"

printf 'tenants:\n  team-a:\n    mail-relay:\n      description: Login of the example mail relay\n      keys:\n        password: not-a-real-password\n' >try/tenants.new
mv try/tenants.new try/tenants.yaml
sleep 3
shot known-value "any-secrets-demo call try secret_search '{\"query\":\"mail\"}' |
  grep -E '\"(name|origin|version)\"'"

shot audit "grep 'msg=audit' try/server.log | head -2 |
  sed -e 's/.*msg=audit //' -e 's/ link=/\\n  link=/'"

# Publish only when every picture was made.
mkdir -p "$repo/docs/images"
cd "$repo"
for n in "${names[@]}"; do
  cp "$work/out/$n.svg" "docs/images/$n.svg"
  grep -rlE "^!\[.+\]\([^)]*images/$n\.svg\)$" README.md docs | while read -r md; do
    awk -v ref="images/$n.svg)" -v txt="$work/out/$n.txt" '
      skip { if ($0 == "```") { skip = 0; print } next }
      /^!\[/ && index($0, ref) { want = 1 }
      want && $0 == "```text" {
        print
        while ((getline l < txt) > 0) print l
        close(txt)
        skip = 1; want = 0; next
      }
      { print }' "$md" >"$work/md"
    cp "$work/md" "$md"
  done
done
echo "screenshots: ${#names[@]} pictures written" >&2
