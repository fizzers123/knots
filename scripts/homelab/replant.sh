#!/usr/bin/env bash
# The mock world again after a restore (GP-010): the mock world keeps its products in
# memory, a restore brings back the database only. This plants every story's world again
# at the times of the reset's live plan (var/live-plan.json, restored with the backup):
#
#   scripts/demo_reset.sh --only live, operators none, background live
#
# Through the reset tunnel, like make homelab-reset. The run finds every work item of the
# plan in the database, so it opens none, sets no number and plants no signal again; it
# checks each item's signals, sections and references, and ends with the mock world's PROD
# tenant reset with live signals and every story's world planted at its time. The worker may
# be stopped meanwhile (make homelab-restore keeps it stopped, so nothing reads a
# half-planted world). Not replayed: what the operators' actions changed in the simulated
# products (an isolation, a block) after the reset; the work items keep their records.
. "$(dirname "$0")/lib.sh"
load_env
started=$(date +%s)
plan=var/live-plan.json
python3 -I scripts/homelab/snapshot.py plan "$plan" ||
  die "the live plan $plan is not a finished reset: make homelab-reset CONFIRM=yes"
stories=$(python3 -I scripts/homelab/snapshot.py stories "$plan")
compose up -d --wait postgres mock-world
trap 'set +e; reset_tunnel_down' EXIT
reset_tunnel_up
export_reset_env
say "plant the mock world again: $stories stories at the times of $plan"
PLAY=no OPERATORS=none BACKGROUND=live OPERATOR_COMMAND="" PLAY_COMMAND="" \
  scripts/demo_reset.sh --only live
say "mock world planted again: $stories stories in $(duration $(($(date +%s) - started)))"
