#!/usr/bin/env bash
# One-shot of the homelab stack (LV-050, H4), on every `up`: configure the imported demo
# realm for this host through kcadm, without editing the realm file. Idempotent.
#
#   - client `vibesoar`: callback, post-logout URI and web origin of KNOTS_PUBLIC_URL;
#   - the one-time code step: required (KNOTS_MFA=on, the default) or disabled (off);
#   - every user of the realm gets a password that is not published in the repository:
#     the one from /opt/homelab/secrets/demo-users.txt (make homelab-init), or a random one
#     (printed as a warning, never the value) for a user the file does not know yet.
#     KNOTS_DEMO_PASSWORDS=published sets the published local-dev-only passwords instead:
#     only scripts/homelab/reset.sh does that, while the Playwright operators sign in;
#   - every user's one-time code (GP-008): the realm export's published seeds are removed
#     and the seed from /opt/homelab/secrets/demo-totp.txt (make homelab-init) becomes the user's
#     only OTP credential, or a random one (a warning names the user, never the value).
#     Always, whatever KNOTS_DEMO_PASSWORDS says: a published seed never stays in Keycloak.
#     The seed goes to kcadm on its standard input, never on a command line.
#
# Never prints a password or a seed.
set -euo pipefail
kc=/opt/keycloak/bin/kcadm.sh
cfg=/tmp/kcadm.config
realm=vibesoar
: "${KC_ADMIN_PASSWORD:?}" "${KNOTS_PUBLIC_URL:?}"
mfa=${KNOTS_MFA:-on}
mode=${KNOTS_DEMO_PASSWORDS:-generated}
case $mfa in on | off) ;; *) echo "keycloak-homelab: KNOTS_MFA must be on or off" >&2; exit 2 ;; esac
case $mode in generated | published) ;; *) echo "keycloak-homelab: KNOTS_DEMO_PASSWORDS must be generated or published" >&2; exit 2 ;; esac

ready=false
for _ in $(seq 120); do
  if "$kc" config credentials --config "$cfg" --server http://keycloak:8080 --realm master \
    --user admin --password "$KC_ADMIN_PASSWORD" >/dev/null 2>&1 &&
    "$kc" get "realms/$realm" --config "$cfg" --fields realm >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 2
done
[ "$ready" = true ] || { echo "keycloak-homelab: Keycloak or the realm '$realm' is not reachable" >&2; exit 1; }

# 1. The client: this host's callback, post-logout URI and web origin only.
id=$("$kc" get clients -r "$realm" --config "$cfg" -q clientId=vibesoar --fields id --format csv --noquotes)
[ -n "$id" ] || { echo "keycloak-homelab: no client vibesoar" >&2; exit 1; }
"$kc" update "clients/$id" -r "$realm" --config "$cfg" \
  -s "redirectUris=[\"$KNOTS_PUBLIC_URL/api/v1/auth/callback\"]" \
  -s "webOrigins=[\"$KNOTS_PUBLIC_URL\"]" \
  -s "attributes.\"post.logout.redirect.uris\"=$KNOTS_PUBLIC_URL/"
echo "keycloak-homelab: client vibesoar redirects to $KNOTS_PUBLIC_URL"

# 2. The one-time code. The whole execution (id, provider, requirement and a priority
# after the password form): a body without the priority resets it to 0, which puts the
# code form before the password form (see scripts/dev_mfa.sh).
flow=authentication/flows/vibesoar-browser-forms/executions
otp_id="" otp_priority=0 password_priority=0
while IFS=, read -r eid provider priority; do
  case $provider in
    auth-otp-form) otp_id=$eid otp_priority=${priority:-0} ;;
    auth-username-password-form) password_priority=${priority:-0} ;;
  esac
done < <("$kc" get "$flow" -r "$realm" --config "$cfg" --fields id,providerId,priority --format csv --noquotes)
[ -n "$otp_id" ] || { echo "keycloak-homelab: no one-time code step in vibesoar-browser-forms" >&2; exit 1; }
requirement=REQUIRED
[ "$mfa" = on ] || requirement=DISABLED
[ "$otp_priority" -gt "$password_priority" ] || otp_priority=$((password_priority + 10))
"$kc" update "$flow" -r "$realm" --config "$cfg" \
  -b "{\"id\":\"$otp_id\",\"providerId\":\"auth-otp-form\",\"requirement\":\"$requirement\",\"priority\":$otp_priority}"
echo "keycloak-homelab: one-time code $requirement"

# 3. Passwords.
declare -A generated=()
file=/opt/homelab/secrets/demo-users.txt
if [ -f "$file" ]; then
  while read -r user password _; do
    case $user in '' | '#'*) continue ;; esac
    generated[$user]=$password
  done <"$file"
fi
random_password() { head -c 18 /dev/urandom | base64 | tr -d '/+=' | cut -c1-20; }
count=0
missing=()
while read -r user; do
  [ -n "$user" ] || continue
  if [ "$mode" = published ]; then
    password="local-dev-only-$user"
  elif [ -n "${generated[$user]:-}" ]; then
    password=${generated[$user]}
  else
    password=$(random_password)
    missing+=("$user")
  fi
  "$kc" set-password -r "$realm" --config "$cfg" --username "$user" --new-password "$password"
  count=$((count + 1))
done < <("$kc" get users -r "$realm" --config "$cfg" -q max=1000 --fields username --format csv --noquotes)
echo "keycloak-homelab: $count demo passwords set ($mode)"
if [ "${#missing[@]}" -gt 0 ]; then
  echo "keycloak-homelab: WARNING no generated password for: ${missing[*]} (a random one was set; run make homelab-init and make homelab-up)" >&2
fi
# 4. One-time code seeds (GP-008). Keycloak keeps an OTP secret as text and uses its UTF-8
# bytes as the HMAC key; the file holds that text in base32, as authenticator apps take it.
# The credential is created through the user representation (PUT users/<id> with
# `credentials`, what the realm import does), after deleting the user's other OTP
# credentials: replacing it on every `up` keeps the file the only source of truth.
declare -A seeds=()
seed_file=/opt/homelab/secrets/demo-totp.txt
if [ -f "$seed_file" ]; then
  while read -r user seed _; do
    case $user in '' | '#'*) continue ;; esac
    seeds[$user]=$seed
  done <"$seed_file"
fi
random_secret() {
  local s=""
  while [ "${#s}" -lt 25 ]; do s+=$(head -c 64 /dev/urandom | tr -dc 'A-Za-z0-9'); done
  printf '%s' "${s:0:25}"
}
otp_data='{\"subType\":\"totp\",\"digits\":6,\"counter\":0,\"period\":30,\"algorithm\":\"HmacSHA1\"}'
seeded=0
unseeded=()
while IFS=, read -r uid user; do
  [ -n "$uid" ] || continue
  secret=""
  if [ -n "${seeds[$user]:-}" ]; then
    secret=$(printf '%s' "${seeds[$user]}" | base32 -d 2>/dev/null || true)
  fi
  if ! [[ $secret =~ ^[A-Za-z0-9]{20,64}$ ]]; then
    secret=$(random_secret)
    unseeded+=("$user")
  fi
  while IFS=, read -r cid ctype; do
    [ "$ctype" = otp ] || continue
    "$kc" delete "users/$uid/credentials/$cid" -r "$realm" --config "$cfg"
  done < <("$kc" get "users/$uid/credentials" -r "$realm" --config "$cfg" --fields id,type --format csv --noquotes)
  printf '{"credentials":[{"type":"otp","userLabel":"KNOTS homelab one-time code","secretData":"{\\"value\\":\\"%s\\"}","credentialData":"%s"}]}' \
    "$secret" "$otp_data" | "$kc" update "users/$uid" -r "$realm" --config "$cfg" --merge -f -
  seeded=$((seeded + 1))
done < <("$kc" get users -r "$realm" --config "$cfg" -q max=1000 --fields id,username --format csv --noquotes)
unset secret seeds
echo "keycloak-homelab: $seeded one-time code seeds set (generated)"
if [ "${#unseeded[@]}" -gt 0 ]; then
  echo "keycloak-homelab: WARNING no generated one-time code seed for: ${unseeded[*]} (a random one was set; run make homelab-init and make homelab-up)" >&2
fi
rm -f "$cfg"
