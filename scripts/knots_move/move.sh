#!/usr/bin/env bash
# The one-time move of an install from before OS-014 (docs/runbook.md, "Moving an install
# to the knots project"): the compose project was called vibesoar, now it is knots, and
# compose would start the new project on empty volumes. Run by the owner of the install,
# never by an agent or a test against a real stack.
#   scripts/knots_move/move.sh [--yes]
# 1. Refuses when the new project already has a container or one of the target volumes.
# 2. Prints what it will stop and copy, then asks for the new project's name (--yes skips).
# 3. Stops the old project's running containers (they are kept, stopped).
# 4. Copies each old volume <old>_<v> into a new volume <new>_<v> with the same driver and
#    labels (the project label renamed, so compose adopts it; without the old config hash,
#    which names the old volume and would make compose offer to recreate the new one
#    empty), offline, and compares both
#    (owner, mode, type, link target and SHA-256 of every file).
# It removes nothing: the old containers and volumes stay until the owner removes them.
# The copy runs in the pinned PostgreSQL image of infra/docker-compose.yml (never pulled).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

COPY_IMAGE=postgres:16.14-alpine@sha256:57c72fd2a128e416c7fcc499958864df5301e940bca0a56f58fddf30ffc07777
COPY_AND_COMPARE='set -eu
cp -a /from/. /to/
listing() {
  cd "$1"
  find . | sort | while IFS= read -r f; do
    stat -c "%n %u %g %a %F" "$f"
    if [ -L "$f" ]; then readlink "$f"; elif [ -f "$f" ]; then sha256sum "$f"; fi
  done
}
[ "$(listing /from)" = "$(listing /to)" ] || { echo "the copy differs from its source" >&2; exit 1; }'

die() { echo "knots-move: $*" >&2; exit 1; }
say() { echo "== knots-move: $*"; }

yes=no
case ${1:-} in
  --yes) yes=yes ;;
  '') ;;
  *) echo "usage: scripts/knots_move/move.sh [--yes]" >&2; exit 2 ;;
esac

docker info >/dev/null 2>&1 || die "Docker does not answer"
target_containers=$(all_containers "$to")
[ -z "$target_containers" ] || die "the project $to has $(count "$target_containers") containers already; nothing is moved into an existing project"

volumes=$(project_volumes "$from")
if [ -z "$volumes" ]; then
  say "the project $from has no volumes: nothing to move"
  exit 0
fi
sources=() targets=()
mapfile -t volume_list <<<"$volumes"
for volume in "${volume_list[@]}"; do
  key=$(docker volume inspect --format "{{index .Labels \"$VOLUME_LABEL\"}}" "$volume")
  [ "$volume" = "${from}_$key" ] || die "$volume is not named ${from}_<volume> after its compose volume label; move it by hand"
  ! volume_exists "${to}_$key" || die "${to}_$key exists already; nothing is copied over an existing volume"
  sources+=("$volume") targets+=("${to}_$key")
done
docker image inspect "$COPY_IMAGE" >/dev/null 2>&1 ||
  die "the copy runs in $COPY_IMAGE, which is not here (never pulled): docker pull or docker load it first"

running=$(running_containers "$from")
echo "Move the compose project $from to $to."
if [ -n "$running" ]; then
  echo "Stop (kept, not removed):"
  printf '  %s\n' $running
else
  echo "Stop: nothing, no container of $from runs."
fi
echo "Copy (the sources stay as they are):"
for i in "${!sources[@]}"; do echo "  ${sources[$i]} -> ${targets[$i]}"; done
echo "Remove: nothing."
if [ "$yes" != yes ]; then
  [ -t 0 ] || die "not a terminal; pass --yes"
  read -r -p "Type $to to continue: " answer
  [ "$answer" = "$to" ] || die "aborted; nothing was changed"
fi

if [ -n "$running" ]; then
  say "stop $(count "$running") containers of $from"
  # shellcheck disable=SC2086
  docker stop $running >/dev/null
fi
still=$(running_containers "$from")
[ -z "$still" ] || die "the project $from still runs $(count "$still") containers; stop them and run the move again"

created=()
for i in "${!sources[@]}"; do
  source=${sources[$i]} target=${targets[$i]}
  driver=$(docker volume inspect --format '{{.Driver}}' "$source")
  args=(--driver "$driver")
  while IFS= read -r label; do
    [ -n "$label" ] || continue
    case $label in
      "$PROJECT_LABEL="*) args+=(--label "$PROJECT_LABEL=$to") ;;
      "$CONFIG_HASH_LABEL="*) ;;
      *) args+=(--label "$label") ;;
    esac
  done < <(docker volume inspect --format '{{range $k, $v := .Labels}}{{$k}}={{$v}}{{"\n"}}{{end}}' "$source")
  while IFS= read -r option; do
    [ -n "$option" ] || continue
    args+=(--opt "$option")
  done < <(docker volume inspect --format '{{range $k, $v := .Options}}{{$k}}={{$v}}{{"\n"}}{{end}}' "$source")
  say "copy $source -> $target"
  docker volume create "${args[@]}" "$target" >/dev/null
  created+=("$target")
  if ! docker run --rm --pull never --network none --user 0:0 --entrypoint sh \
    -v "$source:/from:ro" -v "$target:/to" "$COPY_IMAGE" -c "$COPY_AND_COMPARE"; then
    echo "knots-move: the copy of $source failed; the volumes this run created stay for inspection:" >&2
    printf '  %s\n' "${created[@]}" >&2
    echo "knots-move: remove them (docker volume rm ${created[*]}) before running the move again." >&2
    exit 1
  fi
done

say "done: ${#created[@]} volumes copied into $to; $from is stopped and keeps its volumes"
echo "Next: make dev (or make docker-up) starts $to on the copied volumes."
echo "Once $to is checked, the old project can go (this script never does it):"
echo "  docker compose -p $from down"
echo "  docker volume rm ${sources[*]}"
