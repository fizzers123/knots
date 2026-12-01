#!/usr/bin/env bash
# Local development only: the live demo reset (LV-020). Deletes the demo database and
# builds the live world again:
#
#   scripts/demo_reset.sh [--yes] [--from STEP | --only STEP]
#
# Steps, in order (each can run on its own with --only, or the rest with --from):
#   stop      stop the app containers (api, worker, writers, reconciler)
#   database  drop and create the database of VIBESOAR_DATABASE_URL, migrate, login roles
#   seed      vs-db seed demo: the migrated history (work items below SEC-INC-48213,
#             tagged migrated-history) and the live numbers starting at 48213
#   world     dev secrets, one inventory sync from the CMDB mock, 30 days of signal history
#   capabilities  scripts/demo_capabilities.py (NB-060): capabilities/ committed to the
#             demo content repository (var/flows-repo) by admin1 and fetched into the
#             stack's content repository (compose service content-repo); the request
#             notebooks (Bronze, requests, Act) version 1 in PROD, the connector
#             definitions and every configuration domain (the baseline activations, KNOTS:
#             lint before the first gated promotion, AN-098); synced by admin1; the notebooks
#             the live stories run on (the moved normalise flows, Decide, Enrich) tested,
#             deployed to TEST by admin1, their scenarios passed, promoted by admin2 and
#             enabled. flows and connectors are accepted names of this step
#   config    scripts/demo_config.py: config/rbac/ committed to the flows repository by
#             admin1, the baseline as RBAC version 1 in PROD, the demo change version 2
#             (C14) in TEST with its justification and its shadow evaluation (CF-023)
#   stack     the compose stack, the mock world reset with its signals off, the worker
#             with canaries off and reading a day back
#   live      vs-stories live: every story planted into the mock world in ticket number
#             order, the worker ingests, correlates and enriches; var/live-plan.json
#   finish    the worker again with canaries on, readiness; scripts/demo_capabilities.py
#             --prod: every Silver record notebook (admin1 deploys, admin2 promotes, admin1
#             enables) and Gold notebook in TEST, and for every capability with a Gold
#             consumer (all but sandbox) its equivalence run by admin1, the promotion and
#             the switch to gold by admin2; scripts/demo_connectors.py --optional: the
#             demo's CTI source, taxii-cti and taxii-cti-publish through their life cycle
#             to PROD (AN-090); one UEBA scoring run (vibesoar.ueba.score_users,
#             else the scores wait for minute 17), one insider retention sweep
#             (vibesoar.insider.retention, AN-026: SEC-ITP-48153's deletion shows now, not
#             at 02:37), vs-audit verify
#   play      demo-play (LV-022): the Playwright operators work every story and extra of
#             the plan to its stage (PLAY_COMMAND; make demo-reset sets it, PLAY=no skips)
#
# Not a step (AN-015): the breach demo. The privacy version 1 and the compliance demo
# version 2 (the privacy regimes) are in PROD after the step config; the breach rules (rbac
# demo version 3) come after C14 and their own shadow window, so they cannot be promoted
# here: make demo-breaches does it with the real people once the windows have passed, then
# plays the live breach stories (docs/demo-script.md add-on K).
#
# Knobs (environment or make variables): OPERATORS=none|wait, OPERATOR_COMMAND="...",
# PLAY=no, PLAY_COMMAND="..." (make demo-reset sets both commands to the operators),
# BACKGROUND=live|off, STACK=compose|host, DEMO_ENV_FILE (default .env),
# DEMO_COMPOSE_OVERLAY (extra compose files, separated by ":" as in COMPOSE_FILE, e.g.
# e2e/stack/docker-compose.isolated.yml; the homelab passes its connector overlays, AN-037),
# COMPOSE_PROJECT_NAME, DEMO_API_URL, DEMO_MOCK_WORLD_URL, DEMO_VAR_DIR (default var: the
# plan var/live-plan.json). See docs/runbook.md.
#
# Refuses anything but a database that libpq reaches on 127.0.0.1, localhost or ::1 (the
# URL's host, hostaddr and service parameters are refused), and drops or seeds only a
# database that is missing, empty or carries the demo marker (COMMENT ON DATABASE ... IS
# 'knots-demo'), which the database step sets on the database it creates (LR-9), as the
# local compose's PostgreSQL does on the one it creates with a fresh volume (AN-131). Without
# --yes it asks for the database name before the database step.
set -euo pipefail

steps=(stop database seed world capabilities config stack live finish play)
yes=false
from=""
only=""
usage() { echo "usage: demo_reset.sh [--yes] [--from STEP | --only STEP] (steps: ${steps[*]})" >&2; exit 2; }
# NB-060: the steps flows and connectors became the one step capabilities; both names
# still run it (FROM=flows, ONLY=connectors).
step_name() { case $1 in flows | connectors) echo capabilities ;; *) echo "$1" ;; esac; }
while [ $# -gt 0 ]; do
  case $1 in
    --yes) yes=true ;;
    --from) [ $# -ge 2 ] || usage; from=$(step_name "$2"); shift ;;
    --only) [ $# -ge 2 ] || usage; only=$(step_name "$2"); shift ;;
    *) usage ;;
  esac
  shift
done
known() { local s; for s in "${steps[@]}"; do [ "$s" = "$1" ] && return 0; done; return 1; }
[ -z "$from" ] || known "$from" || usage
[ -z "$only" ] || known "$only" || usage
[ -z "$from" ] || [ -z "$only" ] || usage

cd "$(dirname "$0")/.."
env_file=${DEMO_ENV_FILE:-.env}
override=${VIBESOAR_DATABASE_URL:-}
if [ -f "$env_file" ]; then set -a; . "./$env_file"; set +a; fi
url=${override:-${VIBESOAR_DATABASE_URL:-}}
[ -n "$url" ] || { echo "demo_reset: set VIBESOAR_DATABASE_URL (or run make setup)" >&2; exit 2; }

# Host, user and database name as libpq will connect (LR-9: vibesoar_demo_stories'
# local_target); the password is never printed. DEMO_PYTHON: a Python with the workspace.
py=(uv run --frozen --quiet python)
[ -z "${DEMO_PYTHON:-}" ] || py=("$DEMO_PYTHON")
target=$("${py[@]}" -c '
import sys
from vibesoar_demo_stories.live.adapters import NotLocalError, local_target
try:
    found = local_target(sys.argv[1])
except NotLocalError as error:
    sys.exit(f"demo_reset: {error}; only local databases are reset")
print(found.host, found.user, found.database)' "$url") || exit 2
read -r host user db <<<"$target"
[ -n "$db" ] && [ -n "$user" ] || { echo "demo_reset: no database or user in VIBESOAR_DATABASE_URL" >&2; exit 2; }

operators=${OPERATORS:-none}
play=${PLAY:-yes}
case $play in yes | no) ;; *) echo "demo_reset: PLAY must be yes or no" >&2; exit 2 ;; esac
# PLAY=no runs no operator at all (the items wait, their numbers are skipped).
operator_command=${OPERATOR_COMMAND:-}
play_command=${PLAY_COMMAND:-}
if [ "$play" = no ]; then operator_command="" play_command=""; fi
background=${BACKGROUND:-live}
stack=${STACK:-compose}
case $operators in none | wait) ;; *) echo "demo_reset: OPERATORS must be none or wait" >&2; exit 2 ;; esac
case $background in live | off) ;; *) echo "demo_reset: BACKGROUND must be live or off" >&2; exit 2 ;; esac
case $stack in compose | host) ;; *) echo "demo_reset: STACK must be compose or host" >&2; exit 2 ;; esac

# Which steps run: all, the rest from one, or exactly one.
run_step() {
  if [ -n "$only" ]; then [ "$only" = "$1" ]; return; fi
  if [ -n "$from" ]; then
    local s started=false
    for s in "${steps[@]}"; do
      [ "$s" = "$from" ] && started=true
      if [ "$s" = "$1" ]; then [ "$started" = true ]; return; fi
    done
  fi
  return 0
}

if run_step database && [ "$yes" != true ]; then
  if [ ! -t 0 ]; then
    echo "demo_reset: not a terminal; pass --yes (make demo-reset CONFIRM=yes)" >&2
    exit 1
  fi
  echo "This deletes every ticket, comment, approval and audit record in database '$db'"
  echo "and builds the live demo again. Everybody is signed out."
  read -r -p "Type the database name to continue: " answer
  [ "$answer" = "$db" ] || { echo "Aborted." >&2; exit 1; }
fi

compose=(docker compose -f infra/docker-compose.yml)
if [ -n "${DEMO_COMPOSE_OVERLAY:-}" ]; then
  IFS=: read -r -a overlays <<<"$DEMO_COMPOSE_OVERLAY"
  for overlay in "${overlays[@]}"; do compose+=(-f "$overlay"); done
fi
compose+=(--env-file "$env_file")
hint_compose=("${compose[@]}")
[ -f .env.local-dev ] && [ "$env_file" = .env ] && compose+=(--env-file .env.local-dev)
apps=(api worker activity-consumer identity-reconciler audit-writer)
api_url=${DEMO_API_URL:-http://127.0.0.1:8000}
world_url=${DEMO_MOCK_WORLD_URL:-http://127.0.0.1:8010}
var_dir=${DEMO_VAR_DIR:-var}
plan=$var_dir/live-plan.json
export VIBESOAR_DATABASE_URL=$url
# The operators (LV-022) sign in on this stack's API; the web app's URL is E2E_WEB_URL.
export E2E_API_URL=${E2E_API_URL:-$api_url}

say() { echo "== demo_reset: $*"; }

wait_ready() {  # url, name
  for _ in $(seq 90); do
    curl -fsS -o /dev/null "$1" && return 0
    sleep 1
  done
  echo "demo_reset: $2 is not ready ($1)" >&2
  return 1
}

# The demo marker (LR-9): the state of database $db on compose's PostgreSQL, one of
# missing, empty (no relation outside the system schemas), unmarked or marked.
demo_marker=knots-demo
db_state() {
  local state tables
  state=$(printf '%s\n' "SELECT CASE WHEN NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'db') THEN 'missing' WHEN (SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = :'db') = :'marker' THEN 'marked' ELSE 'unmarked' END;" |
    "${compose[@]}" exec -T postgres psql -U "$user" -d postgres -tAX -v ON_ERROR_STOP=1 \
      -v db="$db" -v marker="$demo_marker") || return 1
  if [ "$state" = unmarked ]; then
    tables=$(printf '%s\n' "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%';" |
      "${compose[@]}" exec -T postgres psql -U "$user" -d "$db" -tAX -v ON_ERROR_STOP=1) || return 1
    [ "$tables" != 0 ] || state=empty
  fi
  echo "$state"
}
# The one hint (AN-131), the same line as docs/runbook.md's, with this stack's compose files
# and env file (the MFA overrides of .env.local-dev play no part in it): the local compose
# marks the database it creates (infra/postgres/initdb); any other needs it by hand.
refuse_unmarked() {
  echo "demo_reset: database '$db' is not marked as a KNOTS demo database; nothing was changed." >&2
  echo "If it is the local demo database, mark it once and run the reset again:" >&2
  echo "  ${hint_compose[*]} exec -T postgres psql -U $user -d postgres -c \"COMMENT ON DATABASE $db IS '$demo_marker'\"" >&2
  exit 1
}
mark_demo_database() {
  printf '%s\n' "COMMENT ON DATABASE :\"db\" IS :'marker';" |
    "${compose[@]}" exec -T postgres psql -U "$user" -d postgres -q -v ON_ERROR_STOP=1 \
      -v db="$db" -v marker="$demo_marker"
}

# The mock world's admin token for vs-stories (LR-6): the compose stack keeps it in a
# volume of its own, so it is copied into a private file outside the repository (which
# compose mounts into the API and the worker): a fresh mktemp directory (0700) under
# $XDG_RUNTIME_DIR, the file created with O_EXCL|O_NOFOLLOW (0600), both deleted on exit.
# Never printed.
admin_dir=""
admin_file=""
cleanup() { [ -z "$admin_dir" ] || rm -rf -- "$admin_dir"; }
trap cleanup EXIT
admin_token() {
  if [ "$stack" = host ]; then
    admin_file=${VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE:-secrets/mock-world-admin.json}
    return
  fi
  if [ -z "$admin_dir" ]; then
    admin_dir=$(mktemp -d "${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/knots-reset.XXXXXXXX")
    chmod 0700 "$admin_dir"
  fi
  admin_file=$admin_dir/mock-world-admin.json
  rm -f -- "$admin_file"
  "${compose[@]}" --profile full run --rm --no-deps -T dev-secrets \
    cat /run/vibesoar/mock-world-admin/mock-world-admin.json |
    python3 -c '
import json, os, sys
ref = "mock-world/admin-token"
values = json.load(sys.stdin)
if not values.get(ref):
    sys.exit("demo_reset: the mock-world admin volume has no admin token")
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
fd = os.open(sys.argv[1], flags, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as out:
    json.dump({ref: values[ref]}, out)' "$admin_file"
}

stories() {
  VIBESOAR_DEV_SECRETS_FILE=$admin_file VIBESOAR_MOCK_WORLD_URL=$world_url uv run vs-stories "$@"
}

# NB-076, NB-060: the API and the worker read the content repository from its own volume,
# never var/flows-repo. After a demo commit the one-shot service content-repo fetches
# var/flows-repo's main into it (KNOTS_CONTENT_FETCH: reset after the reset's commit, a new
# world; fast-forward after a later one). scripts/demo_capabilities.py runs the same
# command (DEMO_CONTENT_PUSH, without a shell). The host stack reads var/flows-repo itself.
# Keep it alike with scripts/homelab/lib.sh's export_reset_env (the homelab's host tools
# after a reset, AN-067; scripts/homelab/tests/test_demo_breaches.py compares the two)
# and e2e/src/content.ts's pushCommand() fallback.
if [ "$stack" = compose ]; then
  export DEMO_CONTENT_PUSH="${compose[*]} --profile full run --rm -T -e KNOTS_CONTENT_FETCH content-repo"
else
  export DEMO_CONTENT_PUSH=""
fi
push_content() {  # reset | fast-forward
  [ "$stack" = compose ] || return 0
  KNOTS_CONTENT_FETCH=$1 "${compose[@]}" --profile full run --rm -T -e KNOTS_CONTENT_FETCH content-repo
}

if run_step stop && [ "$stack" = compose ]; then
  say "stop the app containers"
  running=$("${compose[@]}" --profile full ps --status running -q "${apps[@]}")
  if [ -n "$running" ]; then
    "${compose[@]}" --profile full stop "${apps[@]}"
  fi
fi

if run_step database; then
  say "database '$db': drop, create, migrate, login roles"
  # PostgreSQL runs in compose for both stacks (make dev starts it with make db-up).
  "${compose[@]}" up -d --wait postgres
  state=$(db_state) || { echo "demo_reset: cannot read the state of database '$db'" >&2; exit 1; }
  case $state in missing | empty | marked) ;; *) refuse_unmarked ;; esac
  "${compose[@]}" exec -T postgres dropdb -U "$user" --if-exists --force "$db"
  "${compose[@]}" exec -T postgres createdb -U "$user" "$db"
  mark_demo_database
  uv run vs-db migrate
  VIBESOAR_APP_DB_PASSWORD=${VIBESOAR_APP_DB_PASSWORD:-local-dev-only} \
    VIBESOAR_WORKER_DB_PASSWORD=${VIBESOAR_WORKER_DB_PASSWORD:-local-dev-only} \
    VIBESOAR_AUDIT_DB_PASSWORD=${VIBESOAR_AUDIT_DB_PASSWORD:-local-dev-only} \
    uv run vs-db login-roles
  rm -f "$plan"
fi

if run_step seed; then
  if ! run_step database; then
    state=$(db_state) || { echo "demo_reset: cannot read the state of database '$db'" >&2; exit 1; }
    [ "$state" = marked ] || refuse_unmarked
  fi
  say "seed the migrated history"
  uv run vs-db seed demo
fi

if run_step world; then
  # The CMDB copied into the inventory, and the history of the simulated signal sources
  # for the sources dashboard. Both are idempotent.
  say "dev secrets, inventory sync, signal history"
  uv run vs-sim dev-secrets
  VIBESOAR_DEMO_CONNECTORS=mock uv run vs-inventory sync
  uv run vs-signals backfill --days 30
  # Signed checkpoints describe the old chain; verify would report them as tampering.
  checkpoints=${VIBESOAR_AUDIT_CHECKPOINT_FILE:-}
  if [ -n "$checkpoints" ] && [ -f "$checkpoints" ]; then
    aside="$checkpoints.before-reset-$(date +%Y%m%dT%H%M%S)"
    mv "$checkpoints" "$aside"
    echo "Moved the audit checkpoints of the old chain to $aside"
  fi
fi

if run_step capabilities; then
  # The capabilities as versioned content (NB-060, ADR 0021 section 9 step 5): before the
  # stack starts, so the API and the worker find the request notebooks, the connector
  # definitions and the notebooks the live stories run on in PROD from their first poll.
  # Idempotent with the API's start hooks (BASELINE_ON_START): whichever runs second
  # activates nothing. It needs the flow sandbox (Landlock, seccomp) for the tests and the
  # scenario runs, which use the in-process world here; the worker's own runs use the mock
  # world.
  say "capabilities demo"
  VIBESOAR_DEMO_CONNECTORS=mock uv run python scripts/demo_capabilities.py ||
    echo "demo_reset: the capabilities demo setup did not finish; see above, then run make demo-capabilities" >&2
fi

if run_step config; then
  # The access rules as versioned content (CF-023, ADR 0017): before the stack starts, so
  # the API's first start finds version 1 active; its loaders then count the shadow
  # evaluation of version 2. The owner approval and the promotion happen live (CF-040).
  say "access rules demo"
  uv run python scripts/demo_config.py ||
    echo "demo_reset: the access rules demo setup did not finish; see above, then run make demo-config" >&2
  # Its commits on top of capabilities/ reach the stack's content repository too.
  push_content fast-forward ||
    echo "demo_reset: the access rules did not reach the content repository; run make demo-config again" >&2
fi

if run_step stack && [ "$stack" = host ]; then
  # make dev: its mock world and worker run already; start the worker with
  # VIBESOAR_CANARY_ENABLED=false and the lookbacks above yourself (docs/runbook.md).
  say "host stack: mock world with signals off"
  admin_token
  stories world --signals off
fi
if run_step stack && [ "$stack" = compose ]; then
  say "compose stack: mock world with signals off, worker with canaries off"
  "${compose[@]}" --profile full up -d --wait mock-world
  admin_token
  stories world --signals off
  # The same variables for both calls, or the second would recreate the worker with
  # the defaults.
  reset_env=(VIBESOAR_CANARY_ENABLED=false VIBESOAR_SIGNALS_LOOKBACK_MINUTES=1440
    VIBESOAR_DETECTION_LOOKBACK_MINUTES=1440)
  env "${reset_env[@]}" "${compose[@]}" --profile full up -d --wait --force-recreate worker
  env "${reset_env[@]}" "${compose[@]}" --profile full up -d --wait
  wait_ready "$api_url/readyz" api
fi

if run_step live; then
  say "live: plant the stories, wait for ingest and enrichment ($plan)"
  [ -n "$admin_file" ] || admin_token
  live_args=(live --plan "$plan" --operators "$operators" --background "$background")
  [ -z "$operator_command" ] || live_args+=(--operator-command "$operator_command")
  stories "${live_args[@]}"
fi

if run_step finish; then
  if [ "$stack" = compose ]; then
    say "worker with canaries on"
    "${compose[@]}" --profile full up -d --wait --force-recreate worker
    wait_ready "$api_url/readyz" api
  fi
  # The Silver record and Gold notebooks through their life cycle and the switches
  # (NB-060), now that every promotion gets its promotion canary.
  say "capabilities: Silver record and Gold notebooks to PROD, the switches to gold"
  uv run python scripts/demo_capabilities.py --prod ||
    echo "demo_reset: the Silver record and Gold notebooks are not all in PROD; see above, then run make demo-capabilities PROD=yes" >&2
  # The demo's CTI source (AN-090): the optional definitions taxii-cti and taxii-cti-publish
  # through their life cycle (admin1 commits, syncs and deploys, sbrunner approves the
  # writer as owner, admin2 promotes), so a sighting can be reported and read back.
  say "connectors: taxii-cti and taxii-cti-publish to PROD (the demo's CTI source)"
  uv run python scripts/demo_connectors.py --optional ||
    echo "demo_reset: taxii-cti and taxii-cti-publish are not in PROD; see above, then run uv run python scripts/demo_connectors.py --optional" >&2
  # KNOTS Simple UEBA scores only at minute 17 of every hour (score_users_hourly): one run
  # now, so the users show "Scored by KNOTS Simple UEBA" right after the reset (SM-010).
  say "UEBA: score the users once (vibesoar.ueba.score_users)"
  ueba_job=$(printf '%s\n' "SELECT procrastinate_defer_jobs_v1(ARRAY[ROW('ueba', 'vibesoar.ueba.score_users', 0, NULL, NULL, '{}'::jsonb, NULL)::procrastinate_job_to_defer_v1]);" |
    "${compose[@]}" exec -T postgres psql -U "$user" -d "$db" -tAX -v ON_ERROR_STOP=1 | tr -d '{}')
  ueba_state=""
  for _ in $(seq 120); do
    ueba_state=$(printf '%s\n' "SELECT status FROM procrastinate_jobs WHERE id = :'job';" |
      "${compose[@]}" exec -T postgres psql -U "$user" -d "$db" -tAX -v ON_ERROR_STOP=1 -v job="$ueba_job")
    # todo or doing: still queued or running; anything else is final (or not a job).
    case $ueba_state in todo | doing) ;; *) break ;; esac
    sleep 2
  done
  [ "$ueba_state" = succeeded ] ||
    echo "demo_reset: the UEBA run ended as '${ueba_state:-unknown}'; the scores come at minute 17" >&2
  # AN-026 (ADR 0029 IR6): the insider retention sweep runs daily at 02:37
  # (vibesoar.insider.retention, system scope, the insider version the worker loaded). One
  # run now, so the HR referral case the seed closed no_finding 31 days before the demo's day
  # (SEC-ITP-48153) shows its deletion right after the reset. No queueing lock: the sweep is
  # one transaction and idempotent, and the daily run may be queued already.
  say "insider cases: the retention sweep once (vibesoar.insider.retention)"
  retention_job=$(printf '%s\n' "SELECT procrastinate_defer_jobs_v1(ARRAY[ROW('insider', 'vibesoar.insider.retention', 0, NULL, NULL, jsonb_build_object('timestamp', extract(epoch FROM now())::bigint), NULL)::procrastinate_job_to_defer_v1]);" |
    "${compose[@]}" exec -T postgres psql -U "$user" -d "$db" -tAX -v ON_ERROR_STOP=1 | tr -d '{}')
  retention_state=""
  for _ in $(seq 60); do
    retention_state=$(printf '%s\n' "SELECT status FROM procrastinate_jobs WHERE id = :'job';" |
      "${compose[@]}" exec -T postgres psql -U "$user" -d "$db" -tAX -v ON_ERROR_STOP=1 -v job="$retention_job")
    case $retention_state in todo | doing) ;; *) break ;; esac
    sleep 2
  done
  [ "$retention_state" = succeeded ] ||
    echo "demo_reset: the insider retention sweep ended as '${retention_state:-unknown}'; it runs again at 02:37" >&2
  say "audit chain"
  sleep "${DEMO_SETTLE_SECONDS:-3}" # the audit writer appends every 2 s
  uv run vs-audit verify
fi

if run_step play && [ -n "$play_command" ]; then
  # The post-reset part of demo-play: every remaining step of the plan in the UI. Split
  # like a shell line, run without a shell (as the operator command).
  say "play: the operators work every story and extra to its stage (var/demo-play-report.json)"
  read -r -a play_argv <<<"$play_command"
  "${play_argv[@]}"
  say "audit chain after the operators"
  sleep "${DEMO_SETTLE_SECONDS:-3}"
  uv run vs-audit verify
fi

echo "Database '$db' holds the live demo ($plan). Sign in again: $api_url/api/v1/auth/login?returnTo=/queues/mine"
