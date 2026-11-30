#!/usr/bin/env bash
# make homelab-backup (LV-050, H5): the database (pg_dump), the stack's content repository
# (volume content-repo, NB-060b) and draft worktrees (volume editor-drafts, NB-060c), the
# token volumes, Caddy's CA, the flows repository and the homelab configuration (the env file, the demo users' passwords and one-time code
# seeds) into one directory (mode 0700):
#   var/homelab/backups/<UTC time>/   (BACKUP=<dir> to choose)
# It holds secrets: keep it like the env file. The mock world is in memory and not saved;
# the live plan of the reset (var/live-plan.json) is, so make homelab-restore can plant
# every story's world again at the same times (GP-010).
. "$(dirname "$0")/lib.sh"
load_env
umask 077
dir=${BACKUP:-var/homelab/backups/$(date -u +%Y%m%dT%H%M%SZ)}
[ ! -e "$dir/vibesoar.dump" ] || die "$dir holds a backup already"
mkdir -p "$dir"
chmod 0700 "$dir"
say "backup of $KNOTS_COMPOSE_PROJECT into $dir"
compose exec -T postgres pg_dump -U vibesoar -d vibesoar -Fc --create >"$dir/vibesoar.dump"
image=knots-backend:$KNOTS_IMAGE_TAG
save_volume() {  # name
  docker run --rm --user 0:0 --network none --entrypoint tar \
    -v "${KNOTS_COMPOSE_PROJECT}_$1:/v:ro" "$image" -C /v -czf - . >"$dir/volume-$1.tar.gz"
}
# The content repository the API and the worker read (NB-076): the database's notebook,
# flow and scenario versions name its commits, and a draft's submit commits only there,
# so var/flows-repo is not the same. Right after the dump: a commit is never removed, so
# every commit the dump names is in the archive (a later one only adds to main).
# Then the draft worktrees (NB-060c): the repository's draft branches and worktree entries
# name them, and a draft's saved files are only there until its submit.
for volume in content-repo editor-drafts; do
  if docker volume inspect "${KNOTS_COMPOSE_PROJECT}_$volume" >/dev/null 2>&1; then
    save_volume "$volume"
  fi
done
for volume in dev-secrets mock-world-admin scenario-db-secrets caddy-data; do
  save_volume "$volume"
done
if [ -d var/flows-repo ]; then tar -C var -czf "$dir/flows-repo.tar.gz" flows-repo; fi
if [ -s var/live-plan.json ]; then cp var/live-plan.json "$dir/live-plan.json"; fi
cp "$ENV_FILE" "$dir/env.homelab"
cp "$USERS_FILE" "$dir/demo-users.txt"
cp "$SEEDS_FILE" "$dir/demo-totp.txt"
scripts/homelab/dbsummary.sh >"$dir/summary.txt"
(cd "$dir" && sha256sum ./*.dump ./*.tar.gz $([ -f live-plan.json ] && echo ./live-plan.json) >SHA256SUMS)
cat "$dir/summary.txt"
say "backup done: $dir ($(du -sh "$dir" | cut -f1))"
