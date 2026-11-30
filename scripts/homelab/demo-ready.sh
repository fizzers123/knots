#!/usr/bin/env bash
# make homelab-demo-ready (GP-010): the snapshot of make homelab-snapshot back in minutes,
# checked end to end, before a demo:
#
#   1. make homelab-restore of var/homelab/snapshots/<SNAPSHOT> with REPLANT=yes GAP=skip:
#      the database, volumes, flows repository and live plan; the mock world planted again
#      while the apps are stopped; the signal sources read from now on; start; vs-audit
#      verify; the snapshot's work items unchanged
#   2. make homelab-status
#   3. make homelab-smoke (a real browser signs in through Caddy, opens SEC-INC-48240)
#   4. the snapshot's work items still unchanged, then "ready" with the time it took
#
# Asks first unless CONFIRM=yes. The secrets stay this installation's (SECRETS=keep).
# MAKE and HOMELAB_ENV come from the Makefile (for the smoke). The smoke goes straight to
# Caddy unless SMOKE_VIA is set: never the site file's proxy, which is off between demos.
. "$(dirname "$0")/lib.sh"
load_env
name=${SNAPSHOT:-demo-ready}
case $name in '' | .* | *[!a-z0-9._-]*) die "SNAPSHOT must be a plain name (a-z, 0-9, . _ -)" ;; esac
dir=var/homelab/snapshots/$name
[ -f "$dir/vibesoar.dump" ] || die "no snapshot $dir: make homelab-snapshot after a good reset"
python3 -I scripts/homelab/snapshot.py verify --snapshot "$dir" || die "the snapshot $dir is not complete"
taken=$(date -u -r "$dir/vibesoar.dump" +%Y-%m-%dT%H:%MZ)
if [ "${CONFIRM:-no}" != yes ]; then
  [ -t 0 ] || die "not a terminal; pass CONFIRM=yes"
  echo "This replaces the demo data of $KNOTS_COMPOSE_PROJECT with the snapshot $name (taken $taken)."
  read -r -p "Type the project name to continue: " answer
  [ "$answer" = "$KNOTS_COMPOSE_PROJECT" ] || die "aborted"
fi
started=$(date +%s)
say "demo ready from the snapshot $name (taken $taken)"
BACKUP=$dir CONFIRM=yes REPLANT=yes GAP=skip SECRETS=keep scripts/homelab/restore.sh
restored=$(date +%s)

say "status"
scripts/homelab/status.sh || die "make homelab-status fails after the restore"
checked=$(date +%s)

say "smoke"
"${MAKE:-make}" --no-print-directory homelab-smoke HOMELAB_ENV="${HOMELAB_ENV:-infra/homelab/.env.homelab}" \
  SMOKE_VIA="${SMOKE_VIA:-}" ||
  die "make homelab-smoke fails after the restore"
smoked=$(date +%s)

cutoff=$(sed -n 's/^tickets_cutoff //p' "$dir/summary.txt")
case $cutoff in '' | none) cutoff=infinity ;; esac
now_summary=$(mktemp)
trap 'rm -f "$now_summary"' EXIT
scripts/homelab/dbsummary.sh "$cutoff" >"$now_summary"
python3 -I scripts/homelab/snapshot.py compare "$dir/summary.txt" "$now_summary" ||
  die "the snapshot's work items changed since the start"
done_at=$(date +%s)
echo
say "ready: $KNOTS_PUBLIC_URL from the snapshot $name (taken $taken) in $(duration $((done_at - started)))" \
  "(restore with the mock world $(duration $((restored - started))), status $(duration $((checked - restored))), smoke $(duration $((smoked - checked))))"
