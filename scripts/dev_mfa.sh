#!/usr/bin/env bash
# Local development only: switch the TOTP step of the demo realm off or on.
#   scripts/dev_mfa.sh off|on
# "off" disables the one-time code in Keycloak and writes .env.local-dev with
# VIBESOAR_AUTH_LOCAL_DEV_SKIP_MFA=true so the API accepts password-only logins. VIBESOAR_KC_OTP_REQUIREMENT keeps the
# choice when the Keycloak container is recreated and re-imports the realm. The API refuses that setting unless
# VIBESOAR_ENVIRONMENT=local and all its URLs are local (see apps/api auth settings).
set -euo pipefail
mode=${1:?usage: dev_mfa.sh off|on}
case $mode in
  off) requirement=DISABLED; skip=on ;;
  on) requirement=REQUIRED; skip=off ;;
  *) echo "usage: dev_mfa.sh off|on" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
container=$(docker compose -f infra/docker-compose.yml --env-file .env ps -q keycloak)
[ -n "$container" ] || { echo "dev_mfa: the Keycloak of infra/docker-compose.yml does not run (make db-up)" >&2; exit 1; }
password=$(grep '^VIBESOAR_KEYCLOAK_ADMIN_PASSWORD=' .env | cut -d= -f2-)
kcadm() { docker exec "$container" /opt/keycloak/bin/kcadm.sh "$@"; }
kcadm config credentials --server http://localhost:8080 --realm master \
  --user admin --password "$password" >/dev/null
# Update the whole execution representation: a partial body ({"id", "requirement"}) resets
# its priority to 0, which moves the OTP form before the password form and breaks every
# login ("Invalid username or password" before anything was typed). The OTP form stays
# after the password form (priority above it), as in the realm export.
body=$(kcadm get authentication/flows/vibesoar-browser-forms/executions -r vibesoar | python3 -c '
import json, sys
requirement = sys.argv[1]
executions = json.load(sys.stdin)
otp = next(e for e in executions if e["providerId"] == "auth-otp-form")
password = next(e for e in executions if e["providerId"] == "auth-username-password-form")
otp["requirement"] = requirement
otp["priority"] = max(otp.get("priority") or 0, (password.get("priority") or 0) + 10)
print(json.dumps(otp))' "$requirement")
kcadm update authentication/flows/vibesoar-browser-forms/executions -r vibesoar -b "$body"
# A separate, git-ignored file: tests and host tools read .env, and must not see this.
if [ "$mode" = off ]; then
  printf 'VIBESOAR_AUTH_LOCAL_DEV_SKIP_MFA=true\nVIBESOAR_KC_OTP_REQUIREMENT=DISABLED\n' > .env.local-dev
else
  rm -f .env.local-dev
fi
echo "Keycloak TOTP step: $requirement; local-dev MFA skip: $skip (.env.local-dev)"
echo "Restart the API to apply it (make dev restarts it; containers: make docker-up)."
