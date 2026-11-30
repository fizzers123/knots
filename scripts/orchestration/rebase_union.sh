#!/bin/bash
# usage: rebase_union.sh <branch>  - rebase onto MERGE_BASE (default main); conflicts in the
# append-only shared files (APPEND in common.sh) keep both sides; any other conflict aborts.
set -u
S=$(cd "$(dirname "$0")" && pwd); R=$(cd "$S/../.." && pwd)
. "$S/common.sh"
cd "$R/.worktrees/$1" || exit 1
git rebase -q "$MERGE_BASE" 2>/dev/null && { echo "rebased clean"; exit 0; }
while true; do
  bad=$(git diff --name-only --diff-filter=U | grep -vE "$APPEND")
  if [ -n "$bad" ]; then echo "REAL CONFLICT: $bad"; git rebase --abort; exit 1; fi
  files=$(git diff --name-only --diff-filter=U)
  # shellcheck disable=SC2086
  [ -n "$files" ] && python3 "$S/union_conflicts.py" $files && git add $files
  if GIT_EDITOR=true git rebase --continue >/dev/null 2>&1; then echo "rebased (append conflicts kept both sides)"; exit 0; fi
  [ -d "$(git rev-parse --git-dir)/rebase-merge" ] || { echo "rebase stopped unexpectedly"; exit 1; }
done
