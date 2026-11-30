#!/usr/bin/env bash
# make homelab-demo-breaches (AN-067, docs/homelab.md section 12): make demo-breaches
# (AN-015, docs/demo-script.md add-on K) against the homelab stack: the breach rules (rbac
# demo version 3) into PROD after C14 and their shadow window, then the live breach stories.
# MAKE comes from the Makefile.
#
# - Its host tools reach PostgreSQL through the reset tunnel (127.0.0.1:KNOTS_RESET_PG_PORT,
#   VIBESOAR_DATABASE_URL of the env file): scripts/demo_config.py --breach-rules and
#   --breach-stories. The tunnel is removed on every exit, on success and on failure.
# - What make homelab-reset exports for its operators (lib.sh's operator_env and
#   export_reset_env): Caddy's root certificate for curl, Node and Chromium, the demo
#   passwords and one-time code seeds by their paths (never printed), the stack's URLs, and
#   DEMO_CONTENT_PUSH, the push of admin1's commit into the stack's content repository.
# - Repeatable: before the shadow windows have passed it reports the hours still needed
#   and changes nothing (e2e/src/breachRules.ts).
. "$(dirname "$0")/lib.sh"
load_env
operator_env yes

trap 'set +e; reset_tunnel_down' EXIT
reset_tunnel_up
export_reset_env

# Playwright with another HOME only when the NSS database lives elsewhere; uv keeps its
# cache under the operator's own HOME then.
wrap=()
if [ "${#OPERATOR_WRAP[@]}" -gt 0 ]; then
  wrap=("${OPERATOR_WRAP[@]}" "UV_CACHE_DIR=${UV_CACHE_DIR:-$HOME/.cache/uv}")
fi
say "breach demo on $KNOTS_PUBLIC_URL (database through the tunnel)"
started=$(date +%s)
"${wrap[@]}" "${MAKE:-make}" --no-print-directory demo-breaches
say "breach demo done in $(duration $(($(date +%s) - started)))"
