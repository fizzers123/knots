#!/usr/bin/env bash
# make homelab-reset (LV-050, H6): the live demo reset (scripts/demo_reset.sh, LV-020) with
# the Playwright operators (LV-022), against the homelab stack and its database.
#   scripts/homelab/reset.sh [demo_reset.sh arguments: --yes, --from STEP, --only STEP]
# OPERATOR_COMMAND and PLAY_COMMAND come from the Makefile (empty: no operators).
#
# - The reset's host tools reach PostgreSQL and the mock world through the reset tunnel
#   (127.0.0.1:KNOTS_RESET_PG_PORT and :KNOTS_RESET_WORLD_PORT), removed at the end.
# - The operators sign in through https://KNOTS_HOSTNAME with Chromium on this host, which
#   trusts Caddy's root certificate in $KNOTS_PKI_HOME/.pki/nssdb (default $HOME).
# - They sign in with the generated demo passwords and one-time code seeds:
#   e2e/operators/session.ts reads them from KNOTS_DEMO_PASSWORDS_FILE
#   (infra/homelab/secrets/demo-users.txt) and KNOTS_DEMO_TOTP_FILE (demo-totp.txt), so
#   Keycloak keeps its secrets for the whole run.
# - The host reaches both names through 127.0.0.1 (/etc/hosts), also when the browsers
#   reach them through a reverse proxy in front (docs/homelab.md, sections 2 and 5).
# - With the CTI source set (KNOTS_CTI_*, AN-039, docs/homelab.md section 14), the reader's
#   token goes into the secrets provider first, and the reset's steps capabilities and
#   config read the three other settings from the env file: the root-relative notebook
#   version and demo version 2 of connectors with the external instance. Unset: as before.
. "$(dirname "$0")/lib.sh"
load_env
[ "${KNOTS_MFA:-on}" = on ] || die "one-time codes are off; the reset needs them on: make homelab-mfa-on"
[ "$(landlock_abi)" -ge 6 ] ||
  die "Landlock (ABI 6 or later) is not active: the capabilities step of the reset needs the flow sandbox (docs/homelab.md)"
# The hosts, Caddy's root certificate (trusted by Chromium only when operators run), the
# passwords and seeds files by path, the stack's URLs: lib.sh's operator_env, shared with
# make homelab-demo-breaches. The files are checked before the tunnel opens.
trust=no
[ -z "${OPERATOR_COMMAND:-}${PLAY_COMMAND:-}" ] || trust=yes
operator_env "$trust"

# AN-039: the external TAXII server's token, when the CTI source is set (nothing otherwise).
place_cti_token

trap 'set +e; reset_tunnel_down' EXIT
reset_tunnel_up

# Playwright with another HOME only when the NSS database lives elsewhere (OPERATOR_WRAP).
[ -z "${OPERATOR_COMMAND:-}" ] || export OPERATOR_COMMAND="${OPERATOR_WRAP[*]} $OPERATOR_COMMAND"
[ -z "${PLAY_COMMAND:-}" ] || export PLAY_COMMAND="${OPERATOR_WRAP[*]} $PLAY_COMMAND"
[ -n "${OPERATOR_COMMAND:-}${PLAY_COMMAND:-}" ] || export PLAY=no

export_reset_env
say "demo reset of $KNOTS_COMPOSE_PROJECT (database through the tunnel)"
scripts/demo_reset.sh "$@"
