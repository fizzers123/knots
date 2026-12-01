#!/usr/bin/env bash
# Run by make db-up and make docker-up (and so by make dev) before compose starts the
# knots project (OS-014): an install from before the rename keeps its data in the old
# project's volumes, and a plain start would begin on empty ones.
#   old project running                      refused: stop it and move (scripts/knots_move/move.sh)
#   old volumes, no ${KNOTS_MOVE_TO}_pgdata  refused, unless KNOTS_IGNORE_OLD_PROJECT=1 (start empty)
#   old volumes and the new project's        a note: the old volumes are still there
#   no Docker daemon                         nothing to say (compose reports it)
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
docker info >/dev/null 2>&1 || exit 0
runbook="docs/runbook.md, section \"Moving an install to the knots project\""
running=$(running_containers "$from")
if [ -n "$running" ]; then
  echo "knots-move: the old compose project $from is running ($(count "$running") containers)." >&2
  echo "knots-move: its data moves to $to with scripts/knots_move/move.sh, which stops it first ($runbook)." >&2
  exit 1
fi
volumes=$(project_volumes "$from")
[ -n "$volumes" ] || exit 0
if volume_exists "${to}_pgdata"; then
  echo "knots-move: note: the old project $from still has $(count "$volumes") volumes; remove them once $to is checked ($runbook)." >&2
  exit 0
fi
if [ "${KNOTS_IGNORE_OLD_PROJECT:-0}" = 1 ]; then
  echo "knots-move: note: $to starts on empty volumes; the old project $from keeps its $(count "$volumes") volumes (KNOTS_IGNORE_OLD_PROJECT=1)." >&2
  exit 0
fi
echo "knots-move: the old compose project $from has $(count "$volumes") volumes and $to has no database volume yet." >&2
echo "knots-move: move them with scripts/knots_move/move.sh ($runbook)," >&2
echo "knots-move: or start $to empty with KNOTS_IGNORE_OLD_PROJECT=1 (the old volumes stay)." >&2
exit 1
