#!/usr/bin/env bash
# make homelab-traffic ROUNDS=<n> (AN-053, docs/homelab.md section 12): read traffic for
# the shadow windows. Every demo person signs in through https://KNOTS_HOSTNAME and reads
# their pages (e2e/operators/traffic.op.ts); nothing is changed, and the operator's guard
# fails the run on any request that is not a read, apart from the sign-in and the role
# activation. Before and after it prints what each running shadow evaluation has counted
# (ids, decisions and hours only).
#   ROUNDS             1 to 50 (default 1)
#   KNOTS_USERS_FILE   the demo passwords (default infra/homelab/secrets/demo-users.txt)
#   KNOTS_TOTP_FILE    the one-time code seeds (default infra/homelab/secrets/demo-totp.txt)
#   TRAFFIC_COMMAND    the command that plays the round (default: Playwright, traffic.op.ts)
#
# It works against the stack as it runs: no compose call changes anything, no upgrade, no
# restart, so a running shadow window goes on. Caddy's root certificate is read once
# (read-only) when this checkout has no copy yet. No password, seed or one-time code is
# ever printed: the files are passed by their paths.
. "$(dirname "$0")/lib.sh"
load_env
rounds=${ROUNDS:-1}
if ! [[ $rounds =~ ^[0-9]+$ ]] || [ "$rounds" -lt 1 ] || [ "$rounds" -gt 50 ]; then
  die "ROUNDS must be a whole number from 1 to 50"
fi
for name in "$KNOTS_HOSTNAME" "$KNOTS_AUTH_HOSTNAME"; do
  getent hosts "$name" >/dev/null || die "$name does not resolve on this host; add it to /etc/hosts (docs/homelab.md)"
done
users_file=${KNOTS_USERS_FILE:-$ROOT/$USERS_FILE}
seeds_file=${KNOTS_TOTP_FILE:-$ROOT/$SEEDS_FILE}
[ -r "$users_file" ] || die "the demo passwords file is missing: make homelab-init"
[ -r "$seeds_file" ] || die "the one-time code seeds file is missing: make homelab-init"

pki_home=${KNOTS_PKI_HOME:-$HOME}
if [ "${KNOTS_TLS:-internal}" = internal ]; then
  if [ ! -s "$CA_FILE" ]; then
    export_ca || die "could not read Caddy's root certificate (is the stack up?)"
  fi
  scripts/homelab/ca.sh trust-nss "$pki_home" >/dev/null
  ca_abs=$(realpath "$CA_FILE")
  export NODE_EXTRA_CA_CERTS=$ca_abs CURL_CA_BUNDLE=$ca_abs
fi

export KNOTS_DEMO_PASSWORDS_FILE=$users_file KNOTS_DEMO_TOTP_FILE=$seeds_file
export E2E_WEB_URL=$KNOTS_PUBLIC_URL E2E_API_URL=$KNOTS_PUBLIC_URL TRAFFIC_ROUNDS=$rounds

# Playwright with another HOME only when the NSS database lives elsewhere.
wrap=()
if [ "$pki_home" != "$HOME" ]; then
  wrap=(env "HOME=$pki_home" "PLAYWRIGHT_BROWSERS_PATH=${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}")
fi
read -r -a command <<<"${TRAFFIC_COMMAND:-pnpm --filter @vibesoar/e2e exec playwright test -c operators/playwright.config.ts --reporter=line traffic.op.ts}"
say "read traffic on $KNOTS_PUBLIC_URL: $rounds round(s), every demo person, reads only"
started=$(date +%s)
"${wrap[@]}" "${command[@]}"
say "read traffic done in $(duration $(($(date +%s) - started))) (report: var/demo-traffic-report.json)"
