# The compose project names of the developer's stack (OS-014). Source it.
#   KNOTS_PROJECT         the project of infra/docker-compose.yml (its `name:`)
#   KNOTS_LEGACY_PROJECT  the same stack's project before OS-014; an install keeps it until
#                         its owner runs scripts/knots_move/move.sh
# The only shell definition of the legacy name: move.sh and check.sh read it, and
# scripts/homelab/lib.sh refuses both names for a homelab project.
# shellcheck disable=SC2034
KNOTS_PROJECT=knots
KNOTS_LEGACY_PROJECT=vibesoar
