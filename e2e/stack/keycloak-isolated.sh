#!/usr/bin/env bash
# One-shot of the isolated stack (docker-compose.isolated.yml, LV-022): the realm export
# names the developer's ports, so add this stack's callback and post-logout URIs to the
# client `vibesoar`. Idempotent; runs on every `up`. Local development only.
set -euo pipefail
kcadm=/opt/keycloak/bin/kcadm.sh
for _ in $(seq 90); do
  if "$kcadm" config credentials --server http://keycloak:8080 --realm master \
    --user admin --password "$KC_ADMIN_PASSWORD" >/dev/null 2>&1 &&
    "$kcadm" get realms/vibesoar --fields realm >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
id=$("$kcadm" get clients -r vibesoar -q clientId=vibesoar --fields id --format csv --noquotes)
[ -n "$id" ] || { echo "keycloak-isolated: no client vibesoar" >&2; exit 1; }
"$kcadm" update "clients/$id" -r vibesoar \
  -s "redirectUris=[\"$E2E_CALLBACK_URI\"]" \
  -s "attributes.\"post.logout.redirect.uris\"=$E2E_LOGOUT_URI"
echo "keycloak-isolated: client vibesoar redirects to $E2E_CALLBACK_URI"
