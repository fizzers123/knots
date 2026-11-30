#!/usr/bin/env bash
# make homelab-snapshot (GP-010): after a good reset, make homelab-backup into a fixed,
# named place that make homelab-demo-ready restores:
#   var/homelab/snapshots/<SNAPSHOT>/   (SNAPSHOT=demo-ready by default)
#
# - Only from a good state: the stack passes make homelab-status, the reset's live plan is
#   finished with nothing failed, the audit chain verifies.
# - A quiet worker: the backup is taken with the worker stopped and no canary run in
#   flight, so the snapshot holds no half-done job or canary for the restore to time out.
# - The new snapshot is written next to the old one, verified (checksums, every archive
#   read to its end, the dump's table of contents, the plan), and only then replaces it.
# It holds secrets (like every backup): keep it like the env file.
. "$(dirname "$0")/lib.sh"
load_env
name=${SNAPSHOT:-demo-ready}
case $name in '' | .* | *[!a-z0-9._-]*) die "SNAPSHOT must be a plain name (a-z, 0-9, . _ -)" ;; esac
base=var/homelab/snapshots
target=$base/$name
new=$base/.$name.new
started=$(date +%s)
umask 077
mkdir -p "$base" && chmod 0700 var/homelab "$base"

say "snapshot $name of $KNOTS_COMPOSE_PROJECT: check the state first"
scripts/homelab/status.sh >/dev/null || die "make homelab-status fails: fix the stack before a snapshot"
python3 -I scripts/homelab/snapshot.py plan var/live-plan.json ||
  die "no finished live demo to keep: make homelab-reset CONFIRM=yes first"
compose run --rm --no-deps -T migrate vs-audit verify >/dev/null || die "vs-audit verify fails"

sql() { compose exec -T postgres psql -U vibesoar -d vibesoar -tAX -v ON_ERROR_STOP=1 -c "$1"; }
running_canaries() { sql "SELECT count(*) FROM canary_runs WHERE status = 'running'"; }
restart_worker() { set +e; compose start worker >/dev/null 2>&1; }
trap restart_worker EXIT
quiet=no
for attempt in 1 2 3; do
  for _ in $(seq 60); do [ "$(running_canaries)" = 0 ] && break; sleep 5; done
  say "stop the worker for the backup"
  compose stop worker >/dev/null
  if [ "$(running_canaries)" = 0 ]; then quiet=yes; break; fi
  say "a canary run started meanwhile; worker on again (attempt $attempt of 3)"
  compose start worker >/dev/null
done
[ "$quiet" = yes ] || die "a canary run is in flight after three tries; try again in a few minutes"
doing=$(sql "SELECT count(*) FROM procrastinate_jobs WHERE status = 'doing'")
[ "$doing" = 0 ] || echo "homelab: note: $doing job(s) still marked running after the worker stopped" >&2

rm -rf "$new"
BACKUP=$new scripts/homelab/backup.sh
compose start worker >/dev/null
trap - EXIT
say "worker on again"

say "verify the new snapshot"
python3 -I scripts/homelab/snapshot.py verify --snapshot "$new" || die "the new snapshot $new is not complete; $target is unchanged"
compose exec -T postgres pg_restore --list <"$new/vibesoar.dump" >/dev/null ||
  die "the dump of $new does not read; $target is unchanged"
python3 -I scripts/homelab/snapshot.py install "$new" "$target"
say "snapshot $target ($(du -sh "$target" | cut -f1)) in $(duration $(($(date +%s) - started))): make homelab-demo-ready restores it"
