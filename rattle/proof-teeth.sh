#!/usr/bin/env bash
# proof-teeth.sh CRATE "sed-expr" ... : each mutation must make `rattle-run --proved` FAIL.
set -u
export PATH=$HOME/.rattle/bin:$PATH
crate=$1; shift
killed=0; total=0
for expr in "$@"; do
  total=$((total+1))
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/capos-teeth.XXXX"); cp -r "$crate"/. "$tmp"/
  name=$(basename "$crate")
  sed -i "$expr" "$tmp/src/main.rt"
  if cmp -s "$crate/src/main.rt" "$tmp/src/main.rt"; then echo "NOOP  $expr"; rm -rf "$tmp"; continue; fi
  if rattle-run --proved --build-only --name "$name" "$tmp" >/dev/null 2>"$tmp/err"; then
    echo "SURVIVED  $expr"
  else
    killed=$((killed+1)); echo "KILLED    $expr :: $(grep -m1 -oE 'goal [a-z_A-Z0-9-]+' "$tmp/err" | head -1)"
  fi
  rm -rf "$tmp"
done
echo "proof-teeth: $killed/$total mutations rejected"
[ "$killed" -eq "$total" ]
