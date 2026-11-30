#!/bin/sh
# The editor container (NB-073, ADR 0022 E1): the person router on port 8080 of the compose
# network "editor" only, behind the KNOTS session in the web container's /editor/ (nginx
# auth_request names the person). The router runs one code-server per person, each with
# that person's own home and drafts folder and confined to them (infra/editor/claude/),
# with the assistant on or off: one code-server shared by every platform admin would let
# one write into another's draft, which the other then submits as its author (NB-080).
#   KNOTS_EDITOR_WORKSPACE     the drafts (default /home/knots/drafts)
#   KNOTS_EDITOR_IDLE_MINUTES  idle stop (default 15); the container then starts afresh
#   KNOTS_EDITOR_AI_ASSISTANT  "on" loads the bundled Claude Code extension (NB-075's
#                              switch; default off, ADR 0022 E5: then it is not loaded)
set -eu
workspace=${KNOTS_EDITOR_WORKSPACE:-/home/knots/drafts}
idle_minutes=${KNOTS_EDITOR_IDLE_MINUTES:-15}
case $idle_minutes in '' | *[!0-9]*) echo "KNOTS_EDITOR_IDLE_MINUTES is not a number" >&2; exit 64 ;; esac
[ "$idle_minutes" -ge 2 ] && [ "$idle_minutes" -le 480 ] ||
  { echo "KNOTS_EDITOR_IDLE_MINUTES must be 2 to 480" >&2; exit 64; }
data=$HOME/.local/share/code-server
mkdir -p "$data/Machine" "$data/User" "$workspace"
# The image's settings on every start (offline, no telemetry), as machine settings and
# merged over the user's own: telemetry.telemetryLevel and other application settings are
# read from the user settings only, so a machine setting alone would not hold them.
cp /opt/knots-editor/settings.json "$data/Machine/settings.json"
/opt/knots/venv/bin/python -I -c '
import json, sys
from pathlib import Path
enforced = json.loads(Path(sys.argv[1]).read_text())
user = Path(sys.argv[2])
try:
    current = json.loads(user.read_text()) if user.exists() else {}
except ValueError:
    current = {}
current = current if isinstance(current, dict) else {}
current.update(enforced)
user.write_text(json.dumps(current, indent=2) + "\n")
' /opt/knots-editor/settings.json "$data/User/settings.json"
# ADR 0022 E5: Claude Code is loaded only with the assistant on (NB-075's switch): the
# router gives each person's code-server the extensions folder without it otherwise.
export KNOTS_EDITOR_WORKSPACE=$workspace
export KNOTS_EDITOR_IDLE_MINUTES=$idle_minutes
exec /opt/knots/venv/bin/python -I -m knots_claude.people
