#!/usr/bin/env bash
# make homelab-up (LV-050): start the homelab stack behind Caddy and wait until both names
# answer over TLS. Exports Caddy's root certificate (internal TLS) to infra/homelab.
. "$(dirname "$0")/lib.sh"
load_env
[ -s "$USERS_FILE" ] || die "no demo users' passwords: run make homelab-init"
[ -s "$SEEDS_FILE" ] || die "no demo users' one-time code seeds ($SEEDS_FILE): run make homelab-init"
[ "$(landlock_abi)" -ge 6 ] ||
  echo "homelab: WARNING Landlock (ABI 6 or later) is not active: flow runs will fail; see docs/homelab.md" >&2
mkdir -p var/flows-repo # mounted read only into the API and the worker
say "start $KNOTS_COMPOSE_PROJECT ($KNOTS_PUBLIC_URL)"
compose up -d --wait --remove-orphans
# The database of this stack is a demo database by construction: mark it (LR-9) so the
# demo reset may drop and rebuild it. Idempotent.
compose exec -T postgres psql -U vibesoar -d postgres -q -v ON_ERROR_STOP=1 \
  -c "COMMENT ON DATABASE vibesoar IS 'knots-demo'"
if [ "${KNOTS_TLS:-internal}" = internal ]; then
  export_ca || die "could not read Caddy's root certificate"
  say "Caddy's root certificate: $CA_FILE (make homelab-ca prints how to trust it)"
fi
wait_https "$KNOTS_PUBLIC_URL/readyz" 180 || die "$KNOTS_PUBLIC_URL/readyz does not answer; make homelab-status"
wait_https "$KNOTS_AUTH_URL/realms/vibesoar/.well-known/openid-configuration" 180 ||
  die "$KNOTS_AUTH_URL does not answer; make homelab-status"
say "up: $KNOTS_PUBLIC_URL (sign-in $KNOTS_AUTH_URL)"
echo "Next: make homelab-reset (the live demo), then open $KNOTS_PUBLIC_URL"
