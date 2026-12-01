# Shared by move.sh and check.sh (OS-014). Source it.
#   KNOTS_MOVE_FROM  the old compose project (default KNOTS_LEGACY_PROJECT of projects.sh)
#   KNOTS_MOVE_TO    the new compose project (default knots, the name in infra/docker-compose.yml)
# Every Docker call filters by the exact compose project label, so nothing outside the two
# projects is ever listed or touched.
set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/projects.sh"
PROJECT_LABEL=com.docker.compose.project
VOLUME_LABEL=com.docker.compose.volume
CONFIG_HASH_LABEL=com.docker.compose.config-hash

from=${KNOTS_MOVE_FROM:-$KNOTS_LEGACY_PROJECT}
to=${KNOTS_MOVE_TO:-$KNOTS_PROJECT}

valid_project() { [[ $1 =~ ^[a-z0-9][a-z0-9_-]*$ ]]; }
valid_project "$from" || { echo "knots-move: KNOTS_MOVE_FROM is not a compose project name" >&2; exit 2; }
valid_project "$to" || { echo "knots-move: KNOTS_MOVE_TO is not a compose project name" >&2; exit 2; }
[ "$from" != "$to" ] || { echo "knots-move: KNOTS_MOVE_FROM and KNOTS_MOVE_TO are the same project" >&2; exit 2; }

running_containers() { docker ps --filter "label=$PROJECT_LABEL=$1" --format '{{.Names}}'; }
all_containers() { docker ps -a --filter "label=$PROJECT_LABEL=$1" --format '{{.Names}}'; }
project_volumes() { docker volume ls --filter "label=$PROJECT_LABEL=$1" --format '{{.Name}}'; }
volume_exists() { docker volume inspect "$1" >/dev/null 2>&1; }
count() { if [ -z "$1" ]; then echo 0; else printf '%s\n' "$1" | wc -l | tr -d ' '; fi; }
