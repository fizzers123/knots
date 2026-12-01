# Shared by the homelab scripts (LV-050). Source it; it changes to the repository root.
#   KNOTS_ENV_FILE     the env file (default infra/homelab/.env.homelab)
#   KNOTS_SECRETS_DIR  the folder of the CTI token file (default infra/homelab/secrets)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
ROOT=$(pwd)
OVERLAY=infra/homelab/docker-compose.homelab.yml
ENV_FILE=$(realpath -m "${KNOTS_ENV_FILE:-infra/homelab/.env.homelab}")
CA_FILE=${KNOTS_CA_FILE:-infra/homelab/knots-homelab-ca.crt}

SECRETS_DIR=$(realpath -m "${KNOTS_SECRETS_DIR:-infra/homelab/secrets}")
USERS_FILE=infra/homelab/secrets/demo-users.txt
SEEDS_FILE=infra/homelab/secrets/demo-totp.txt

say() { echo "== homelab: $*"; }
die() { echo "homelab: $*" >&2; exit 1; }

load_env() {
  [ -f "$ENV_FILE" ] || die "no $ENV_FILE: run make homelab-init first"
  set -a
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  set +a
  [ -n "${KNOTS_PUBLIC_URL:-}" ] || die "$ENV_FILE has no KNOTS_PUBLIC_URL: run make homelab-init"
  # The local stack's project and its name before OS-014, as in scripts/knots_move/projects.sh
  # (test_homelab.py keeps them alike): a homelab never shares a project with it.
  case ${KNOTS_COMPOSE_PROJECT:-} in
    '' | knots | vibesoar) die "KNOTS_COMPOSE_PROJECT must be set and must be neither knots nor vibesoar (the local stack's project)" ;;
  esac
  # demo_reset.sh reads COMPOSE_PROJECT_NAME; every compose call here passes -p as well.
  export COMPOSE_PROJECT_NAME=$KNOTS_COMPOSE_PROJECT
  # The notebook editor (NB-073): KNOTS_EDITOR=on in the env file adds the
  # compose profile "editor"; its image is this stack's own, built by homelab-build.
  case ${KNOTS_EDITOR:-off} in on | off) ;; *) die "KNOTS_EDITOR must be on or off" ;; esac
  export KNOTS_EDITOR_IMAGE=knots-editor:${KNOTS_IMAGE_TAG:-homelab}
}

# The editor is part of this stack (KNOTS_EDITOR=on).
editor_on() { [ "${KNOTS_EDITOR:-off}" = on ]; }
# Claude in the editor (NB-075): KNOTS_EDITOR_AI_ASSISTANT=on adds the egress overlay.
editor_ai_on() { editor_on && [ "${KNOTS_EDITOR_AI_ASSISTANT:-off}" = on ]; }

# The Landlock ABI of this kernel (0: none), which the flow sandbox needs (6 or later).
# /sys/kernel/security/lsm when securityfs is mounted, else the kernel itself
# (landlock_create_ruleset with LANDLOCK_CREATE_RULESET_VERSION; WSL has no securityfs).
landlock_abi() {
  local abi
  if [ -r /sys/kernel/security/lsm ] && ! grep -qw landlock /sys/kernel/security/lsm; then
    echo 0
    return
  fi
  abi=$(python3 -I -c 'import ctypes
libc = ctypes.CDLL(None, use_errno=True)
print(max(libc.syscall(444, None, ctypes.c_size_t(0), ctypes.c_uint32(1)), 0))' 2>/dev/null) || abi=0
  echo "${abi:-0}"
}

# Connector egress to an internal product (AN-037, docs/homelab.md section 13): each overlay
# only when its setting is in the env file, so without them the project is exactly as before.
connector_overlays() {
  if [ -n "${KNOTS_CONNECTOR_EGRESS_DENIED_NETWORKS:-}" ]; then
    echo infra/homelab/docker-compose.homelab-egress-denied.yml
  fi
  if [ -n "${KNOTS_CONNECTOR_CA_FILE:-}" ]; then
    echo infra/homelab/docker-compose.homelab-connector-ca.yml
  fi
  if [ -n "${KNOTS_CONNECTOR_HOST:-}" ]; then
    echo infra/homelab/docker-compose.homelab-connector-host.yml
  fi
}

# The homelab's CTI source (AN-039, docs/homelab.md section 14): with KNOTS_CTI_TAXII_URL
# set, the settings are checked again (make homelab-init's rules, the token file too) and
# the reader's token goes into the stack's secrets provider under
# taxii-cti/<instance id>/api-token: the volume's own writer, the one-shot service
# dev-secrets, runs scripts/homelab/cti_secret.py (mounted read-only) with the token file
# on stdin, never as an argument or a variable, and never printed. Unset: nothing happens.
cti_source_on() { [ -n "${KNOTS_CTI_TAXII_URL:-}" ]; }
place_cti_token() {
  cti_source_on || return 0
  python3 -I scripts/homelab/init.py --env "$ENV_FILE" --secrets-dir "$SECRETS_DIR" --check-cti ||
    die "the CTI source settings are refused (see above); fix them and run make homelab-init"
  local reference="taxii-cti/$KNOTS_CTI_INSTANCE_ID/api-token"
  local token="$SECRETS_DIR/$KNOTS_CTI_TOKEN_FILE"
  say "CTI source: the reader's token into the secrets provider as $reference"
  compose run --rm --no-deps -T \
    -v "$ROOT/scripts/homelab/cti_secret.py:/opt/homelab/cti_secret.py:ro" \
    --entrypoint python dev-secrets -I /opt/homelab/cti_secret.py "$reference" <"$token" ||
    die "the CTI token was not placed (make homelab-up first: it creates the secrets file)"
}

# Always with the profile "full" (and "editor" when it is on): caddy depends on the api and web services, which the base
# file puts in that profile, so a call without it is an invalid project.
compose() {
  local profiles=(--profile full)
  local files=(-f infra/docker-compose.yml -f "$OVERLAY") overlay
  for overlay in $(connector_overlays); do files+=(-f "$overlay"); done
  if editor_on; then profiles+=(--profile editor); fi
  if editor_ai_on; then files+=(-f infra/editor/egress/compose.yml); fi
  docker compose -p "$KNOTS_COMPOSE_PROJECT" "${files[@]}" \
    --env-file "$ENV_FILE" "${profiles[@]}" "$@"
}

# Runs the one-shot keycloak-homelab with the current environment (KNOTS_DEMO_PASSWORDS)
# and returns its exit code. `up` recreates it with this configuration, so a later
# `compose up` of the reset keeps the same mode.
keycloak_apply() {
  local id status
  compose up -d --no-deps keycloak-homelab >/dev/null || return 1
  id=$(compose ps -aq keycloak-homelab)
  [ -n "$id" ] || return 1
  status=$(docker wait "$id") || return 1
  compose logs --no-log-prefix keycloak-homelab 2>&1 | tail -n 5
  [ "$status" = 0 ]
}

# Caddy's internal root certificate into $CA_FILE (public: a certificate, not a key).
export_ca() {
  local tmp
  tmp=$(mktemp)
  for _ in $(seq 30); do
    if compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt >"$tmp" 2>/dev/null &&
      [ -s "$tmp" ]; then
      install -m 0644 "$tmp" "$CA_FILE"
      rm -f "$tmp"
      return 0
    fi
    sleep 1
  done
  rm -f "$tmp"
  return 1
}

# curl through this host's Caddy, whatever the host's own DNS says about the two names,
# trusting the exported CA (internal TLS) or the system store (your own certificate).
curl_front() {
  local addr=${KNOTS_BIND_ADDRESS:-0.0.0.0} port=${KNOTS_HTTPS_PORT:-443}
  case $addr in 0.0.0.0 | ::) addr=127.0.0.1 ;; esac
  local args=(--resolve "$KNOTS_HOSTNAME:$port:$addr" --resolve "$KNOTS_AUTH_HOSTNAME:$port:$addr")
  if [ "${KNOTS_TLS:-internal}" = internal ] && [ -s "$CA_FILE" ]; then args+=(--cacert "$CA_FILE"); fi
  curl "${args[@]}" "$@"
}

# The URL answers over TLS (see curl_front).
wait_https() {  # url, seconds
  local args=(-fsS -o /dev/null --max-time 5)
  for _ in $(seq "${2:-120}"); do
    curl_front "${args[@]}" "$1" 2>/dev/null && return 0
    sleep 1
  done
  return 1
}

# The reset tunnel (service reset-tunnel, profile reset): PostgreSQL and the mock world on
# 127.0.0.1:KNOTS_RESET_PG_PORT and :KNOTS_RESET_WORLD_PORT of the host, for the host-side
# tools of the reset and the replant. reset_tunnel_down removes it again.
reset_tunnel_up() {
  say "reset tunnel on 127.0.0.1:$KNOTS_RESET_PG_PORT (PostgreSQL) and :$KNOTS_RESET_WORLD_PORT (mock world)"
  compose --profile reset up -d --no-deps reset-tunnel
  local port
  for port in "$KNOTS_RESET_PG_PORT" "$KNOTS_RESET_WORLD_PORT"; do
    for _ in $(seq 30); do (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 1; done
  done
}
reset_tunnel_down() {
  compose --profile reset rm -sf reset-tunnel >/dev/null 2>&1 || true
  say "reset tunnel removed"
}

# What scripts/demo_reset.sh needs to work on this stack through the tunnel, and what the
# host tools after a reset need (make homelab-demo-breaches, AN-067). VIBESOAR_DATABASE_URL
# (127.0.0.1:KNOTS_RESET_PG_PORT) comes from the env file through load_env.
export_reset_env() {
  DEMO_ENV_FILE=$(realpath --relative-to="$ROOT" "$ENV_FILE")
  export DEMO_ENV_FILE
  # The homelab overlay, then the connector overlays in force, separated by ":" as in
  # COMPOSE_FILE: the reset recreates the API and the worker with the same egress and CA.
  local overlays=$OVERLAY overlay
  for overlay in $(connector_overlays); do overlays+=":$overlay"; done
  export DEMO_COMPOSE_OVERLAY=$overlays
  export DEMO_API_URL=$KNOTS_PUBLIC_URL
  export DEMO_MOCK_WORLD_URL=http://127.0.0.1:$KNOTS_RESET_WORLD_PORT
  # The push of a demo commit into the stack's content repository (NB-076), the same
  # command scripts/demo_reset.sh builds from these variables (keep the two alike; the
  # homelab tests compare them). demo_reset.sh sets it again for its own steps; the
  # Playwright operators and scripts/demo_config.py after a reset read it from here.
  local compose_argv=(docker compose -f infra/docker-compose.yml)
  local -a parts
  IFS=: read -r -a parts <<<"$overlays"
  for overlay in "${parts[@]}"; do compose_argv+=(-f "$overlay"); done
  compose_argv+=(--env-file "$DEMO_ENV_FILE")
  export DEMO_CONTENT_PUSH="${compose_argv[*]} --profile full run --rm -T -e KNOTS_CONTENT_FETCH content-repo"
}

# The Playwright operators on this host (make homelab-reset, make homelab-demo-breaches):
# both names resolve here, curl and Node trust Caddy's root certificate (internal TLS; and
# Chromium's NSS database in KNOTS_PKI_HOME, default $HOME, when the argument is yes), the
# demo passwords and one-time code seeds are passed by their paths only
# (KNOTS_DEMO_PASSWORDS_FILE, KNOTS_DEMO_TOTP_FILE: Keycloak keeps its secrets), and the
# web and API URLs are the stack's. OPERATOR_WRAP: the prefix that runs Playwright with
# another HOME, only when the NSS database lives elsewhere (empty otherwise).
operator_env() {  # trust-chromium: yes | no
  local name pki_home=${KNOTS_PKI_HOME:-$HOME} ca_abs
  for name in "$KNOTS_HOSTNAME" "$KNOTS_AUTH_HOSTNAME"; do
    getent hosts "$name" >/dev/null || die "$name does not resolve on this host; add it to /etc/hosts (docs/homelab.md)"
  done
  local users_file=$ROOT/$USERS_FILE seeds_file=$ROOT/$SEEDS_FILE
  [ -r "$users_file" ] || die "$users_file is missing: make homelab-init"
  [ -r "$seeds_file" ] || die "$seeds_file is missing: make homelab-init"
  if [ "${KNOTS_TLS:-internal}" = internal ]; then
    export_ca || die "could not read Caddy's root certificate (make homelab-up first)"
    if [ "${1:-no}" = yes ]; then scripts/homelab/ca.sh trust-nss "$pki_home"; fi
    ca_abs=$(realpath "$CA_FILE")
    export CURL_CA_BUNDLE=$ca_abs NODE_EXTRA_CA_CERTS=$ca_abs # curl (readiness), Node (API calls)
  fi
  export KNOTS_DEMO_PASSWORDS_FILE=$users_file KNOTS_DEMO_TOTP_FILE=$seeds_file
  export E2E_WEB_URL=$KNOTS_PUBLIC_URL E2E_API_URL=$KNOTS_PUBLIC_URL
  OPERATOR_WRAP=()
  if [ "$pki_home" != "$HOME" ]; then
    OPERATOR_WRAP=(env "HOME=$pki_home" "PLAYWRIGHT_BROWSERS_PATH=${PLAYWRIGHT_BROWSERS_PATH:-$HOME/.cache/ms-playwright}")
  fi
}

# Seconds as "3m 07s".
duration() { printf '%dm %02ds' $(($1 / 60)) $(($1 % 60)); }
