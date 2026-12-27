#!/usr/bin/env bash
# Runs the fenced blocks tagged "sh ci" of the given Markdown files, in order and
# in one shell, so the docs cannot drift from the code. They run in a new folder
# with an empty HOME, no other environment and the built binaries on PATH.
# Usage: scripts/docs-quickstart.sh <directory of the binaries> <file.md>...
set -euo pipefail
bin=$(cd "$1" && pwd)
shift
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/home"
{
  echo 'set -euo pipefail; shopt -s inherit_errexit'
  echo "trap 'kill \$(jobs -p) 2>/dev/null; wait' EXIT"
  for md in "$@"; do
    awk '$0 == "```sh ci" {on=1; found=1; next} /^```$/{on=0} on; END {exit !found}' "$md" ||
      { echo "no 'sh ci' blocks in $md" >&2; exit 1; }
  done
} >"$work/all.sh"
(cd "$work" && env -i HOME="$work/home" PATH="$bin:$PATH" bash -x all.sh)
