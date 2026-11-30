# Sourced by merge.sh, mergeseq.sh, mergequeue.sh and rebase_union.sh: the settings and
# checks they share, so each value is written once. Not executable on its own.
#
# MERGE_BASE     the branch every issue branch is rebased onto and merged into (default main)
# MERGE_TRAILER  the trailer of the merge commit (merge.sh); set it to your own agent's line

MERGE_BASE=${MERGE_BASE:-main}

# uv and pnpm installed per user (the default of their install scripts).
[ -d "$HOME/.local/bin" ] && PATH=$HOME/.local/bin:$PATH && export PATH

# Conflicts in these append-only shared files keep both sides (rebase_union.sh).
APPEND='^(apps/worker/src/vibesoar_worker/canary/definitions\.yaml|flows/README\.md)$'

# The load-sensitive timing tests. merge.sh reruns a failure of TIMING alone under the
# benchmark lock; mergequeue.sh retries a branch after 10 minutes when every failure is in
# QUEUE_RETRY, which is TIMING plus the config loader's two-process switch test (since
# 2026-11-17: it failed once under the load of three agents and passes alone).
# tests/test_merge_queue.py proves both still match exactly the tests they matched before.
BENCH_FILES='test_calls_latency\.py|test_seal_latency\.py|test_gold_latency\.py|test_bronze_latency\.py'
TIMING="($BENCH_FILES)::|test_role_review\.py::test_a_black_holed_idp_never_blocks_other_sessions|test_config_sweep\.py::test_the_sweep_passes_on_the_baseline_in_under_30_seconds"
QUEUE_RETRY="$TIMING|test_loader\.py::test_two_processes_switch_within_ten_seconds_of_a_promotion"

# The files of a commit range that lie outside an owns regex (the lockfiles always pass).
outside_owns() { git diff --name-only "$1" | grep -vE "$2|^uv\.lock$|^pnpm-lock\.yaml$"; }

# The merge check must run the database tests, never skip them: VIBESOAR_DATABASE_URL from
# the repository's .env becomes VIBESOAR_TEST_DATABASE_URL. Stops with the key's name when
# .env or the value is missing. Usage: require_test_database <repository root>
require_test_database() {
  if [ ! -f "$1/.env" ]; then
    echo "SETUP FAILED: no .env in the repository root; it must set VIBESOAR_DATABASE_URL (the database tests use it)"; return 1
  fi
  VIBESOAR_TEST_DATABASE_URL=$(grep "^VIBESOAR_DATABASE_URL=" "$1/.env" | tail -n1 | cut -d= -f2-)
  if [ -z "$VIBESOAR_TEST_DATABASE_URL" ]; then
    echo "SETUP FAILED: VIBESOAR_DATABASE_URL is missing or empty in .env (the database tests use it)"; return 1
  fi
  export VIBESOAR_TEST_DATABASE_URL
}
