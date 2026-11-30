#!/usr/bin/env bash
# make homelab-mfa-off / homelab-mfa-on (LV-050, H4): one-time codes at sign-in.
# "off" is for a demo only: Keycloak drops the code step and the API's demo password-only
# switch (VIBESOAR_AUTH_DEMO_PASSWORD_ONLY with its acknowledgement, LV-040) accepts a
# password-only sign-in and step-up, recorded as demo-no-mfa; the web app shows
# "Demo: no MFA" in its banner (LV-041). The env file keeps the choice.
. "$(dirname "$0")/lib.sh"
mode=${1:?usage: mfa.sh on|off}
case $mode in on | off) ;; *) die "usage: mfa.sh on|off" ;; esac
python3 -I scripts/homelab/init.py --env "$ENV_FILE" --set "KNOTS_MFA=$mode" >/dev/null
load_env
if [ "$mode" = off ]; then
  echo "homelab: WARNING one-time codes OFF: a password alone signs in, privileged step-up included. Demo only." >&2
fi
if [ -n "$(compose ps -q api 2>/dev/null)" ]; then
  compose up -d --wait
  say "codes $mode: Keycloak and the API updated"
else
  say "codes $mode: applied at the next make homelab-up"
fi
