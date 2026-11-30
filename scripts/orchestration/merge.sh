#!/bin/bash
# usage: merge.sh <branch> <owned-path-regex> <merge title>
# Rebases the branch in .worktrees/<branch> onto MERGE_BASE (default main), refuses files
# outside the regex (the issue's Owns, plus the lockfiles), runs make check in the worktree
# and merges --no-ff into MERGE_BASE, which the repository's main checkout must have checked
# out. MERGE_BASE is checked again only when its tree differs from the tested one; a failure
# reverts. Needs .env in the repository root with VIBESOAR_DATABASE_URL (docs/vibe-coding.md).
set -u
R=$(cd "$(dirname "$0")/../.." && pwd); B=$1; RE=$2; T=$3
# MERGE_BASE, PATH, the timing tests (BENCH_FILES, TIMING), outside_owns, require_test_database
. "$R/scripts/orchestration/common.sh"
LOG=$R/var/orchestration; mkdir -p "$LOG"
GUARD="$R/scripts/orchestration/guard.sh"  # CPU, IO and memory guardrails (2026-11-11)
TRAILER=${MERGE_TRAILER:-"Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>"}
# Worktrees have no .env: point the DB tests at the local server explicitly, or stop.
require_test_database "$R" || exit 1
on=$(git -C "$R" symbolic-ref -q --short HEAD)
[ "$on" = "$MERGE_BASE" ] || { echo "SETUP FAILED: the main checkout is on '$on', not on MERGE_BASE '$MERGE_BASE'"; exit 1; }
cd "$R/.worktrees/$B" || exit 1
[ -n "$(git status --short)" ] && { echo "DIRTY worktree"; git status --short | head; exit 1; }
git rebase -q "$MERGE_BASE" || { echo "REBASE FAILED"; git rebase --abort; exit 1; }
bad=$(outside_owns "$MERGE_BASE...HEAD" "$RE")
[ -n "$bad" ] && { echo "OUTSIDE OWNS:"; echo "$bad"; exit 1; }
uv sync --all-packages -q; pnpm install --frozen-lockfile >/dev/null 2>&1
out=$("$GUARD" make -k check 2>&1); rc=$?; echo "$out" > "$LOG/worktree-check-$B.log"
# Ended by the guard (no memory), or by a signal: make prints no "make: ***" line then.
if [ $rc -ne 0 ] && ! echo "$out" | grep -q 'make: \*\*\*'; then echo "CHECK ENDED in worktree (rc=$rc)"; echo "$out" | grep '^guard:' | tail -3; exit 1; fi
echo "$out" | grep -iE '✖|passed|failed' | head -3
if echo "$out" | grep -q 'make: \*\*\*'; then
  # -k runs every target, so the failures are complete. Failed only in the load-sensitive
  # timing tests (TIMING, inside py-test or py-bench): rerun just those, alone under the
  # benchmark lock; they must pass there. Anything else fails the merge as before.
  targets=$(echo "$out" | grep -oE 'make: \*\*\* \[[^]]*: [a-z-]+\]' | grep -oE '[a-z-]+\]$' | tr -d ']' | sort -u)
  ids=$(echo "$out" | grep -E '^FAILED ' | awk '{print $2}' | sort -u)
  if [ -n "$ids" ] && [ -z "$(echo "$targets" | grep -vxE 'py-test|py-bench|check')" ] \
     && [ -z "$(echo "$ids" | grep -vE "$TIMING")" ]; then
    echo "timing-only failures, rerunning alone:"; echo "$ids"
    bench=$(echo "$ids" | grep -E "$BENCH_FILES" || true); rest=$(echo "$ids" | grep -vE "$BENCH_FILES" || true)
    ok=1; set -f  # parametrized ids carry brackets: no globbing
    [ -n "$bench" ] && { "$GUARD" flock "${TMPDIR:-/tmp}/vibesoar-bench.lock" uv run pytest -q -m benchmark $bench >> "$LOG/worktree-check-$B.log" 2>&1 || ok=0; }
    [ -n "$rest" ] && { "$GUARD" flock "${TMPDIR:-/tmp}/vibesoar-bench.lock" uv run pytest -q $rest >> "$LOG/worktree-check-$B.log" 2>&1 || ok=0; }
    [ $ok = 1 ] || { echo "CHECK FAILED in worktree (timing tests failed alone too)"; exit 1; }
    echo "timing tests passed alone"
  else
    echo "CHECK FAILED in worktree"; echo "$out" | grep -E 'FAILED|error' | head -10; exit 1
  fi
fi
TESTED=$(git rev-parse 'HEAD^{tree}')
cd "$R" && git merge -q --no-ff "$B" -m "$T" -m "$TRAILER" || exit 1
# The tested tree is what main now holds (rebased onto main, merged one at a time): the
# second make check would test identical files. Only re-check when the trees differ.
if [ "$(git rev-parse 'HEAD^{tree}')" = "$TESTED" ]; then echo "main: same tree as the tested branch, check skipped"; echo MERGED; exit 0; fi
uv sync --all-packages -q; pnpm install --frozen-lockfile >/dev/null 2>&1
out=$("$GUARD" make check 2>&1); rc=$?; echo "$out" > "$LOG/main-check-$B.log"
if [ $rc -ne 0 ] && ! echo "$out" | grep -q 'make: \*\*\*'; then echo "MAIN CHECK ENDED (rc=$rc) - reverting"; git revert -m 1 --no-edit HEAD; exit 1; fi
echo "main: $(echo "$out" | grep -E '^=+ .*(passed|failed)' | head -1)"
echo "$out" | grep -q 'make: \*\*\*' && { echo "MAIN CHECK FAILED - reverting"; echo "$out" | grep -E '^(FAILED|ERROR) |✖|×' | head -10; git revert -m 1 --no-edit HEAD; exit 1; }
echo MERGED
