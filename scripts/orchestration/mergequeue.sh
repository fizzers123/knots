#!/usr/bin/env bash
# Merge the branches listed in a queue file (branch|regex|title per line) one at a time.
# A merge refused only by load-sensitive timing tests is retried once after 10 minutes; any
# other failure stops the queue. Lines are consumed as they are merged, so more can be appended.
# usage: mergequeue.sh [--dry-run] [queue file, default var/orchestration/merge-queue.txt]
# --dry-run checks every line without rebasing, testing, merging or consuming it, and needs
# no .env, no remote and no site file: it exits 1 when any line would not merge.
cd "$(dirname "$0")/../.." || exit 1
. scripts/orchestration/common.sh
DRY=0; [ "${1:-}" = --dry-run ] && { DRY=1; shift; }
Q=${1:-var/orchestration/merge-queue.txt}
BENCH=$QUEUE_RETRY

# One queue line, judged as merge.sh would: why it would not merge, or nothing.
refusal() {
  local b=$1 r=$2 t=$3 wt=".worktrees/$1" conflicts
  case "$t" in \[*\]*) ;; *) echo "title '$t' does not start with [<issue id>]"; return ;; esac
  git rev-parse -q --verify "refs/heads/$b" >/dev/null || { echo "no branch $b"; return; }
  [ -d "$wt" ] || { echo "no worktree $wt"; return; }
  [ -z "$(git -C "$wt" status --short)" ] || { echo "DIRTY worktree"; return; }
  [ "$(git -C "$wt" symbolic-ref -q --short HEAD)" = "$b" ] || { echo "$wt is not on $b"; return; }
  echo | grep -qE "$r"; [ $? -eq 2 ] && { echo "the owns regex is not a valid extended regex"; return; }
  local bad; bad=$(outside_owns "$MERGE_BASE...$b" "$r")
  [ -n "$bad" ] && { echo "OUTSIDE OWNS: $(echo "$bad" | tr '\n' ' ')"; return; }
  conflicts=$(git merge-tree --write-tree --name-only --no-messages "$MERGE_BASE" "$b"); local merged=$?
  [ $merged -gt 1 ] && { echo "git merge-tree failed (git 2.38 or later needed)"; return; }
  conflicts=$(echo "$conflicts" | tail -n +2 | grep -vE "$APPEND")
  [ -n "$conflicts" ] && echo "REAL CONFLICT: $(echo "$conflicts" | tr '\n' ' ')"
}

dry_run() {
  local line b rest t r why n=0 refused=0
  [ -f "$Q" ] || { echo "dry run: no queue file $Q"; return 1; }
  while IFS= read -r line || [ -n "$line" ]; do
    [ -z "$line" ] && continue
    n=$((n + 1))
    case "$line" in *\|*\|*) ;; *) echo "line $n would not merge: not branch|regex|title"; refused=$((refused + 1)); continue ;; esac
    b=${line%%|*}; rest=${line#*|}; t=${rest##*|}; r=${rest%|*}
    why=$(refusal "$b" "$r" "$t")
    if [ -n "$why" ]; then echo "$b would not merge: $why"; refused=$((refused + 1))
    else echo "$b would merge onto $MERGE_BASE as: $t"; fi
  done < "$Q"
  echo "dry run: $n lines, $((n - refused)) would merge, $refused would not"
  [ $refused -eq 0 ]
}

[ $DRY = 1 ] && { dry_run; exit $?; }
while :; do
  line=$(head -n1 "$Q")
  [ -z "$line" ] && { echo "queue empty"; exit 0; }
  b=${line%%|*}; rest=${line#*|}; t=${rest##*|}; r=${rest%|*}
  for attempt in 1 2; do
    scripts/orchestration/mergeseq.sh "$b" "$r" "$t" > "var/orchestration/$b-merge.out" 2>&1
    if git log --format=%s -1 "$MERGE_BASE" | grep -qF "${t%%]*}]"; then
      echo "$b merged ($(git log --format=%h -1 "$MERGE_BASE")) on attempt $attempt"; break
    fi
    fails=$(grep -E '^FAILED' "var/orchestration/worktree-check-$b.log" "var/orchestration/main-check-$b.log" 2>/dev/null | sed 's/^[^:]*://' | sort -u)
    other=$(printf '%s\n' "$fails" | grep -vE "$BENCH" | grep -v '^$')
    echo "$b not merged on attempt $attempt; failures:"; printf '%s\n' "$fails" | head -8
    if [ -n "$other" ] || [ -z "$fails" ] || [ $attempt -eq 2 ]; then echo "queue stopped at $b"; exit 1; fi
    sleep 600
  done
  sed -i 1d "$Q"
done
