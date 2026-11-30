#!/bin/bash
# usage: mergeseq.sh <branch> <regex> <title> [<branch> <regex> <title> ...]
# Merges one branch after the other (never in parallel: Vitest times out under load).
S=$(cd "$(dirname "$0")" && pwd); LOG=$S/../../var/orchestration; mkdir -p "$LOG"
. "$S/common.sh"
# No branch is rebased while the merge check could not run its database tests.
require_test_database "$S/../.." || exit 1
while [ $# -ge 3 ]; do
  b=$1 re=$2 t=$3; shift 3
  echo "== $b: $(bash "$S/rebase_union.sh" "$b")"
  bash "$S/merge.sh" "$b" "$re" "$t" > "$LOG/merge-$b.log" 2>&1
  echo "   $(grep -vE '^ (delete|create|rename) mode' "$LOG/merge-$b.log" | grep -E 'MERGED|FAILED|OUTSIDE|DIRTY|reverting|main:' | tr '\n' ' ')"
done
