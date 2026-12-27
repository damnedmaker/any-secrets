#!/usr/bin/env bash
# Documentation rules: README.md follows the template, docs/README.md has one
# numbered simple-to-complex path, every config key, command and tool has a
# reference entry, no unsupported claims. ANY_DOCS_DENYLIST may
# name a file (kept outside this public repository) of words that must not
# appear, one per line. Usage: scripts/check-docs.sh
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
bad() { echo "docs: $*" >&2; fail=1; }

# README template.
[ "$(wc -l <README.md)" -le 150 ] || bad "README.md is longer than 150 lines"
want='What you get|Quick start|When not to use it|Documentation|Other any projects|Development|License'
got=$(sed -n 's/^## //p' README.md | paste -sd'|' -)
[ "$got" = "Why|$want" ] || bad "README.md sections are '$got', want 'Why|$want'"
sed '/^## What you get/q' README.md | grep -qx '```mermaid' || bad "README.md has no diagram before 'What you get'"

# The numbered path: each page builds only on earlier steps and adds one idea.
mapfile -t steps < <(sed -nE 's/^[0-9]+\. \[[^]]*\]\(([^)]+)\).*/docs\/\1/p' docs/README.md)
[ "${#steps[@]}" -gt 0 ] || bad "docs/README.md has no numbered path"
earlier=()
for s in "${steps[@]}"; do
  grep -q '^New here: ' "$s" || bad "$s has no 'New here:' line"
  on=$(grep -m1 '^Builds on: ' "$s" || true)
  if [ "${#earlier[@]}" -eq 0 ]; then
    [ "$on" = "Builds on: nothing" ] || bad "$s is step 1 and must say 'Builds on: nothing'"
  else
    links=$(grep -oE '\]\([^)]+\)' <<<"$on" | sed -E 's/^\]\(|\)$//g' || true)
    [ -n "$links" ] || bad "$s does not link the step it builds on"
    for l in $links; do
      t=$(realpath -m --relative-to=. "$(dirname "$s")/$l")
      printf '%s\n' "${earlier[@]}" | grep -qxF "$t" || bad "$s builds on $t, not an earlier step"
    done
  fi
  earlier+=("$s")
done

# Every quickstart, guide and example is on the path or under Further.
listed=$(grep -oE '\]\([^)#]+' docs/README.md | sed 's/^](//' | while read -r l; do realpath -m --relative-to=. "docs/$l"; done)
shopt -s nullglob
for f in docs/quickstart/*.md docs/guides/*.md docs/reference/*.md examples/*; do
  grep -qxF "$f" <<<"$listed" || bad "docs/README.md does not list $f"
done
shopt -u nullglob

if grep -rnE '!\[[[:space:]]*\]\(' README.md docs --include='*.md' >&2; then
  bad "a picture has no alt text"
fi

# The first example: at most 5 commands, and the README shows the same ones.
block() { awk -v open="$2" '$0 == open {on++; next} /^```$/ {if (on) exit} on' "$1"; }
if [ "${#steps[@]}" -gt 0 ]; then
  first=$(block "${steps[0]}" '```sh ci')
  [ "$(grep -cvE '^\s*(#|$)' <<<"$first")" -le 5 ] || bad "step 1 has more than 5 commands"
  [ -n "$first" ] || bad "step 1 has no 'sh ci' block"
  [ "$(block README.md '```sh ci')" = "$first" ] || bad "README.md quick start differs from ${steps[0]}"
fi

# Every configuration key, command and tool has a reference entry. The keys are
# the full dotted names, read from the koanf tags of the Config struct.
keys=$(awk '
  /^type [A-Za-z]+ struct \{/ {s = $2; next}
  /^}/ {s = ""}
  s && match($0, /koanf:"[a-z_]+"/) {i = ++n[s]; name[s, i] = substr($0, RSTART + 7, RLENGTH - 8); kind[s, i] = $2}
  function walk(s, p,    i, t, list) {
    for (i = 1; i <= n[s]; i++) {
      t = kind[s, i]; list = sub(/^\[\]/, "", t) ? "[]" : ""
      if (t in n) walk(t, p name[s, i] list "."); else print p name[s, i]
    }
  }
  END {walk("Config", "")}' internal/config/config.go)
tools=$(grep -oE 'Tool\{Name: "[a-z_]+"' internal/mcpserver/tools.go | cut -d'"' -f2 || true)
commands=$(grep -rhoE 'Use: +"[a-z]+"' internal/cli | cut -d'"' -f2 || true)
[ -n "$keys" ] || bad "no config key found in internal/config/config.go"
[ -n "$tools" ] || bad "no tool found in internal/mcpserver/tools.go"
[ -n "$commands" ] || bad "no command found in internal/cli"
for k in $keys; do
  grep -qF "| \`$k\` |" docs/reference/configuration.md || bad "no reference entry for the config key $k"
done
for t in $tools; do
  grep -qx "## $t" docs/reference/tools.md || bad "no reference entry for the tool $t"
done
for c in $commands; do
  grep -qE "any-secrets ([a-z]+ )?$c" docs/reference/configuration.md || bad "no reference entry for the command $c"
done

# Every picture under docs is written by scripts/screenshots.sh and is used.
outputs=$(scripts/screenshots.sh --list)
while read -r f; do
  grep -qxF "$f" <<<"$outputs" || bad "$f is not written by scripts/screenshots.sh"
done < <(find docs -type f -regextype posix-extended -iregex '.*\.(svg|png|jpe?g|gif|webp)')
for f in $outputs; do
  [ -f "$f" ] || bad "$f is missing, run mise run docs:screenshots"
  grep -rqF "${f#docs/})" README.md docs --include='*.md' || bad "$f is not shown on any page"
done

# The text block under each picture says what the picture shows.
for f in $outputs; do
  [ -f "$f" ] || continue
  drawn=$(sed -n 's/^<text [^>]*>\(.*\)<\/text>$/\1/p' "$f" | sed 's/&lt;/</g; s/&gt;/>/g; s/&amp;/\&/g')
  while read -r md; do
    shown=$(awk -v ref="${f#docs/})" '
      /^!\[/ && index($0, ref) {want = 1; next}
      want && $0 == "```text" {want = 0; on = 1; next}
      on && $0 == "```" {exit}
      on' "$md")
    [ "$shown" = "$drawn" ] || bad "the text block under $f in $md differs from the picture, run mise run docs:screenshots"
  done < <(grep -rlF "${f#docs/})" README.md docs --include='*.md' || true)
done

# Claims that nothing supports today.
if grep -rniwE 'stable|production[- ]ready|secure by default' README.md docs >&2; then
  bad "unsupported claim in a README"
fi

if [ -n "${ANY_DOCS_DENYLIST:-}" ]; then
  [ -s "$ANY_DOCS_DENYLIST" ] || bad "ANY_DOCS_DENYLIST is empty or missing"
  if grep -rniF -f "$ANY_DOCS_DENYLIST" README.md docs examples >&2; then bad "a denied word is in the docs"; fi
else
  echo "check-docs: ANY_DOCS_DENYLIST not set, word search skipped" >&2
fi

[ "$fail" = 0 ] && echo "check-docs ok" >&2
exit "$fail"
