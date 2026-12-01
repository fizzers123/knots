#!/bin/bash
# usage: mergeseq.sh <branch> <regex> <title> [<branch> <regex> <title> ...]
# Merges one branch after the other (never in parallel: Vitest times out under load).
S=$(cd "$(dirname "$0")" && pwd); LOG=$S/../../var/orchestration; mkdir -p "$LOG"
. "$S/common.sh"
# No branch is rebased while the merge check could not run its database tests.
require_test_database "$S/../.." || exit 1
# The logs one merge attempt writes; a later attempt overwrites them.
ATTEMPT_LOGS="merge worktree-check main-check"
stamps() { local name; for name in $ATTEMPT_LOGS; do stat -c '%n %.9Y %s' "$LOG/$name-$1.log" 2>/dev/null || echo "$name none"; done; }
# Keeps each attempt's logs as <log>-<branch>.<n>.log beside the latest, n counting up per
# branch, so a queue stop keeps its failures after the next attempt (AN-121).
keep_attempt() {
  local b=$1 before=$2 n=1 name
  while [ -e "$LOG/merge-$b.$n.log" ]; do n=$((n + 1)); done
  for name in $ATTEMPT_LOGS; do
    [ -f "$LOG/$name-$b.log" ] || continue
    echo "$before" | grep -qxF "$(stat -c '%n %.9Y %s' "$LOG/$name-$b.log")" && continue
    cp "$LOG/$name-$b.log" "$LOG/$name-$b.$n.log"
  done
}
while [ $# -ge 3 ]; do
  b=$1 re=$2 t=$3; shift 3
  echo "== $b: $(bash "$S/rebase_union.sh" "$b")"
  before=$(stamps "$b")
  bash "$S/merge.sh" "$b" "$re" "$t" > "$LOG/merge-$b.log" 2>&1
  keep_attempt "$b" "$before"
  echo "   $(grep -vE '^ (delete|create|rename) mode' "$LOG/merge-$b.log" | grep -E 'MERGED|FAILED|OUTSIDE|DIRTY|reverting|main:' | tr '\n' ' ')"
done
