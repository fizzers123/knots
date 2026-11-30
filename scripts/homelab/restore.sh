#!/usr/bin/env bash
# make homelab-restore BACKUP=<dir> (LV-050, H5; GP-010): replace the homelab database and
# volumes with a backup of make homelab-backup, plant the mock world again, start the stack
# and verify the audit chain. Deletes the current demo data. Asks first unless CONFIRM=yes.
#
# The content repository (volume content-repo, NB-060b) always comes back with the
# database, on any installation: the database's versions name its commits. A backup from
# before NB-060b has none; the volume then stays as it is (a note says how to fetch the
# restored var/flows-repo into it, which is exact only if no draft was submitted since).
# A backup from before FT-012 holds the flat notebook layout: the restore moves it again at
# the end (vs-notebooks move-tiers, idempotent).
# The draft worktrees (volume editor-drafts, NB-060c) come back with it: its draft branches
# and worktree entries name them, and a draft's saved files exist nowhere else. The leavers'
# pending editor wipes (.leavers/) of this volume stay: a restore never undoes one. A backup
# from before NB-060c has none; the volume then stays as it is (a note says what that means).
#
#   REPLANT=auto|yes|no  plant every story's world into the mock world again (scripts/
#                        homelab/replant.sh) before the apps start; auto: when the backup
#                        has the reset's live plan. The mock world keeps its products in
#                        memory, so without it the incidents' products are not the backup's
#   GAP=read|skip        read: the worker reads what the simulated sources published since
#                        the backup (nothing lost, new work items possible); skip: the
#                        sources' cursors start now, as for a snapshot (homelab-demo-ready)
#   SECRETS=keep|backup  whose secrets (see below)
#
# Secrets. The env file (settings, service secrets) is never replaced. On the same
# installation (the backup's compose project and host name are this one's) the demo users'
# passwords and one-time code seeds (infra/homelab/secrets/) are never replaced either, and
# the token volumes and Caddy's CA come back with the backup. On another installation this
# one keeps its own: its demo users' files, its token volumes and its CA, unless
# SECRETS=backup, which takes the backup's demo users' files (the previous ones are kept as
# <file>.before-restore-<time>) and its token volumes and CA.
. "$(dirname "$0")/lib.sh"
load_env
dir=${BACKUP:-}
[ -n "$dir" ] && [ -f "$dir/vibesoar.dump" ] || die "BACKUP=<directory of make homelab-backup> is required"
replant=${REPLANT:-auto} gap=${GAP:-read} secrets=${SECRETS:-keep}
case $replant in auto) if [ -f "$dir/live-plan.json" ]; then replant=yes; else replant=no; fi ;; yes | no) ;; *) die "REPLANT must be auto, yes or no" ;; esac
case $gap in read | skip) ;; *) die "GAP must be read or skip" ;; esac
case $secrets in keep | backup) ;; *) die "SECRETS must be keep or backup" ;; esac
(cd "$dir" && sha256sum --quiet -c SHA256SUMS) || die "$dir: checksums do not match"
[ "$replant" = no ] || [ -f "$dir/live-plan.json" ] || die "$dir has no live plan: REPLANT=yes needs one (REPLANT=no restores without)"
if [ -f "$dir/env.homelab" ] && python3 -I scripts/homelab/snapshot.py same-installation "$dir/env.homelab" "$ENV_FILE"; then
  same=yes
else
  same=no
fi
if [ "${CONFIRM:-no}" != yes ]; then
  [ -t 0 ] || die "not a terminal; pass CONFIRM=yes"
  echo "This replaces the database and the token volumes of $KNOTS_COMPOSE_PROJECT with $dir."
  read -r -p "Type the project name to continue: " answer
  [ "$answer" = "$KNOTS_COMPOSE_PROJECT" ] || die "aborted"
fi
started=$(date +%s)
if [ "$same" = yes ]; then
  say "secrets: the same installation ($KNOTS_COMPOSE_PROJECT on $KNOTS_HOSTNAME); its env file and demo users' files stay"
  volumes=(dev-secrets mock-world-admin scenario-db-secrets caddy-data)
  python3 -I scripts/homelab/snapshot.py same-secrets "$dir" infra/homelab/secrets ||
    echo "homelab: note: the backup's demo passwords or seeds differ from this installation's; this installation keeps its own" >&2
elif [ "$secrets" = backup ]; then
  say "secrets: another installation; SECRETS=backup takes the backup's demo users' files, token volumes and CA (the env file stays)"
  volumes=(dev-secrets mock-world-admin scenario-db-secrets caddy-data)
else
  say "secrets: another installation; this one keeps its env file, demo users' files, token volumes and CA (SECRETS=backup takes the backup's)"
  volumes=()
fi
apps=(caddy api worker activity-consumer identity-reconciler audit-writer)
say "stop the apps"
compose stop "${apps[@]}"
compose up -d --wait postgres
say "database: drop, restore from $dir/vibesoar.dump"
compose exec -T postgres dropdb -U vibesoar --if-exists --force vibesoar
compose exec -T postgres pg_restore -U vibesoar -d postgres --create --exit-on-error <"$dir/vibesoar.dump"
compose exec -T postgres psql -U vibesoar -d postgres -q -v ON_ERROR_STOP=1 \
  -c "COMMENT ON DATABASE vibesoar IS 'knots-demo'"
image=knots-backend:$KNOTS_IMAGE_TAG
# The script runs in the volume's container on its mount point ($1).
replace_all='find "$1" -mindepth 1 -delete && tar -C "$1" -xzf -'
# The drafts, without dropping a pending editor wipe: .leavers/ stays (a link there is
# removed itself) and the backup's tombstones are added to it.
replace_but_leavers='set -eu
if [ -L "$1/.leavers" ]; then rm -f "$1/.leavers"; fi
find "$1" -mindepth 1 -maxdepth 1 ! -name .leavers -exec rm -rf {} +
tar -C "$1" -xzf -'
restore_volume() {  # name [script]
  say "volume $1"
  docker run --rm -i --user 0:0 --network none --entrypoint sh \
    -v "${KNOTS_COMPOSE_PROJECT}_$1:/v" "$image" \
    -c "${2:-$replace_all}" sh /v <"$dir/volume-$1.tar.gz"
}
if [ -f "$dir/volume-content-repo.tar.gz" ]; then
  restore_volume content-repo
else
  echo "homelab: note: $dir has no content repository (a backup from before NB-060b): the volume content-repo stays as it is; to replace its main with the restored var/flows-repo's, run the one-shot service content-repo with KNOTS_CONTENT_FETCH=reset (docs/homelab.md section 6)" >&2
fi
if [ -f "$dir/volume-editor-drafts.tar.gz" ]; then
  restore_volume editor-drafts "$replace_but_leavers"
else
  echo "homelab: note: $dir has no editor drafts (a backup from before NB-060c): the volume editor-drafts stays as it is; a draft of the restored content repository without its worktree shows no saved files, and opening it again checks it out from its branch (docs/homelab.md section 6)" >&2
fi
for volume in "${volumes[@]}"; do
  [ -f "$dir/volume-$volume.tar.gz" ] || continue
  restore_volume "$volume"
done
if [ "$same" = no ] && [ "$secrets" = backup ]; then
  python3 -I scripts/homelab/snapshot.py take-secrets "$dir" infra/homelab/secrets --stamp "$(date -u +%Y%m%dT%H%M%SZ)"
fi
if [ -f "$dir/flows-repo.tar.gz" ]; then
  say "flows repository var/flows-repo"
  rm -rf var/flows-repo.restore && mkdir -p var/flows-repo.restore
  tar -C var/flows-repo.restore -xzf "$dir/flows-repo.tar.gz"
  rm -rf var/flows-repo && mv var/flows-repo.restore/flows-repo var/flows-repo && rmdir var/flows-repo.restore
fi
if [ -f "$dir/live-plan.json" ]; then
  say "the reset's live plan var/live-plan.json"
  mkdir -p var && install -m 0600 "$dir/live-plan.json" var/live-plan.json
fi
say "login roles and grants"
compose run --rm --no-deps -T db-roles >/dev/null
say "database and volumes restored in $(duration $(($(date +%s) - started)))"
if [ "$replant" = yes ]; then
  # The apps are still stopped: the worker reads the mock world only once it is the
  # backup's world again (its enrichment, intake, canaries and sweeps see no other).
  scripts/homelab/replant.sh
fi
if [ "$gap" = skip ]; then
  # The worker starts reading the simulated sources from now, not from the backup's time:
  # what they published in between (their deterministic background) would open work items
  # the backup does not have. The products' records are the replanted ones either way.
  say "signal sources: read from now on (GAP=skip)"
  compose exec -T postgres psql -U vibesoar -d vibesoar -q -v ON_ERROR_STOP=1 -c \
    "UPDATE signal_source_cursors SET cursor_at = greatest(cursor_at, now()), boundary_ids = '[]'::jsonb, updated_at = now()"
fi
say "start"
up_started=$(date +%s)
scripts/homelab/up.sh
say "started in $(duration $(($(date +%s) - up_started)))"
say "audit chain"
compose run --rm --no-deps -T migrate vs-audit verify
# The audit writer may have chained new events since the start: the backup's records must
# be a prefix of the chain now (same hash at the backup's head), and nothing else is lost.
cutoff=$(sed -n 's/^tickets_cutoff //p' "$dir/summary.txt")
case $cutoff in '' | none) cutoff=infinity ;; esac
after=$(scripts/homelab/dbsummary.sh "$cutoff")
echo "-- backup:";   grep -v '^audit_head_hash \|^tickets_digest ' "$dir/summary.txt" | sed 's/^/   /'
echo "-- restored:"; echo "$after" | grep -v '^audit_head_hash \|^tickets_digest ' | sed 's/^/   /'
head_seq=$(sed -n 's/^audit_head //p' "$dir/summary.txt")
head_hash=$(sed -n 's/^audit_head_hash //p' "$dir/summary.txt")
if [ -n "$head_hash" ]; then
  case $head_seq in '' | *[!0-9]*) die "$dir/summary.txt: no audit head" ;; esac
  now_hash=$(compose exec -T postgres psql -U vibesoar -d vibesoar -tAX \
    -c "SELECT hash FROM audit_log WHERE seq = $head_seq")
  [ "$now_hash" = "$head_hash" ] || die "the audit record $head_seq differs from the backup"
fi
# The worker may open new work items from live signals right after the start: at least
# the backup's.
[ "$(echo "$after" | sed -n 's/^tickets //p')" -ge "$(sed -n 's/^tickets //p' "$dir/summary.txt")" ] ||
  die "fewer work items than in the backup"
# The backup's work items themselves: unchanged (state, priority, team, assignee).
if grep -q '^tickets_digest ' "$dir/summary.txt"; then
  now_summary=$(mktemp)
  echo "$after" >"$now_summary"
  if python3 -I scripts/homelab/snapshot.py compare "$dir/summary.txt" "$now_summary"; then
    say "the backup's work items are unchanged (states, priorities, teams, assignees)"
  elif [ "$gap" = skip ]; then
    rm -f "$now_summary"
    die "the backup's work items changed after the start"
  else
    echo "homelab: note: live signals read since the backup changed some of its work items (GAP=read)" >&2
  fi
  rm -f "$now_summary"
fi
# FT-012: a backup from before the move brings the flat layout of capabilities/ back with
# its database. vs-notebooks move-tiers moves it again: one commit of renames by KNOTS, one
# audit record, nothing when there is nothing to move. Until then PROD keeps running its
# versions (their commits are read as they are) and the sync keeps reading the flat layout.
say "notebooks in their kinds' folders (FT-012)"
compose exec -T api vs-notebooks move-tiers ||
  echo "homelab: note: vs-notebooks move-tiers did not move the content repository (its line above says why); run the sync, then compose exec api vs-notebooks move-tiers (docs/runbook.md, the upgrade step of FT-012)" >&2
say "restored from $dir in $(duration $(($(date +%s) - started))): work items and the audit chain up to record ${head_seq:-none} match the backup"
