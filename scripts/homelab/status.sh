#!/usr/bin/env bash
# make homelab-status (LV-050): host requirements, containers, published ports, TLS,
# sign-in and the secrets check. Exits non-zero when something is wrong.
. "$(dirname "$0")/lib.sh"
load_env
bad=0
ok() { echo "ok   $*"; }
warn() { echo "WARN $*"; }
fail() { echo "FAIL $*"; bad=1; }

echo "-- host"
abi=$(landlock_abi)
if [ "$abi" -ge 6 ]; then
  ok "Landlock ABI $abi is active (kernel $(uname -r)): the flow sandbox works"
else
  fail "Landlock ABI 6 or later is not active (ABI $abi, kernel $(uname -r), /sys/kernel/security/lsm: $(cat /sys/kernel/security/lsm 2>/dev/null || echo missing)); flow runs fail. docs/homelab.md, Requirements"
fi
docker_version=$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo 0)
if [ "${docker_version%%.*}" -ge 24 ] 2>/dev/null; then ok "Docker $docker_version"; else fail "Docker 24 or later needed (found $docker_version)"; fi
mem_gb=$(awk '/MemTotal/ { printf "%d", $2 / 1024 / 1024 + 0.5 }' /proc/meminfo)
if [ "$mem_gb" -ge 8 ]; then ok "${mem_gb} GB RAM"; else warn "${mem_gb} GB RAM (8 GB recommended)"; fi
for name in "$KNOTS_HOSTNAME" "$KNOTS_AUTH_HOSTNAME"; do
  if getent hosts "$name" >/dev/null; then ok "$name resolves on this host ($(getent hosts "$name" | awk '{print $1; exit}'))"
  else warn "$name does not resolve on this host (make homelab-reset needs it: /etc/hosts)"; fi
done

echo "-- containers ($KNOTS_COMPOSE_PROJECT)"
compose ps --format 'table {{.Service}}\t{{.State}}\t{{.Status}}' || fail "compose ps"
for service in postgres keycloak mock-world scenario-db api worker activity-consumer identity-reconciler audit-writer web caddy; do
  state=$(docker inspect --format '{{.State.Status}}' "$(compose ps -aq "$service" 2>/dev/null)" 2>/dev/null || echo missing)
  [ "$state" = running ] || fail "$service is $state"
done
if editor_on; then
  state=$(docker inspect --format '{{.State.Health.Status}}' "$(compose ps -aq editor 2>/dev/null)" 2>/dev/null || echo missing)
  [ "$state" = healthy ] && ok "editor is healthy (NB-073)" || fail "editor is $state"
  networks=$(docker inspect --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$(compose ps -aq editor)" 2>/dev/null || echo "")
  if editor_ai_on; then
    expected="${KNOTS_COMPOSE_PROJECT}_editor ${KNOTS_COMPOSE_PROJECT}_editor-egress "
  else
    expected="${KNOTS_COMPOSE_PROJECT}_editor "
  fi
  [ "$networks" = "$expected" ] && ok "editor is on its internal networks only" ||
    fail "editor networks: ${networks:-none} (only ${expected% } allowed)"
fi

echo "-- published ports (only caddy may have any)"
published=0
while read -r name ports; do
  [ -n "$name" ] || continue
  case $ports in *'->'*) ;; *) continue ;; esac
  published=1
  case $name in
    "$KNOTS_COMPOSE_PROJECT"-caddy-*) ok "$name: $ports" ;;
    "$KNOTS_COMPOSE_PROJECT"-reset-tunnel-*) warn "$name: $ports (only while make homelab-reset runs)" ;;
    *) fail "$name publishes $ports" ;;
  esac
done < <(docker ps --filter "label=com.docker.compose.project=$KNOTS_COMPOSE_PROJECT" --format '{{.Names}} {{.Ports}}')
[ "$published" = 1 ] || fail "nothing is published (is caddy running?)"

echo "-- TLS and sign-in"
if [ "${KNOTS_TLS:-internal}" = internal ]; then
  if [ -s "$CA_FILE" ] && command -v openssl >/dev/null; then
    ok "root certificate $CA_FILE, $(openssl x509 -in "$CA_FILE" -noout -enddate)"
  elif [ ! -s "$CA_FILE" ]; then
    fail "no $CA_FILE (make homelab-ca)"
  fi
fi
if curl_front -fsS -o /dev/null --max-time 5 "$KNOTS_PUBLIC_URL/readyz"; then ok "$KNOTS_PUBLIC_URL/readyz"; else fail "$KNOTS_PUBLIC_URL/readyz"; fi
issuer=$(curl_front -fsS --max-time 5 "$KNOTS_AUTH_URL/realms/vibesoar/.well-known/openid-configuration" 2>/dev/null |
  python3 -I -c 'import json, sys; print(json.load(sys.stdin).get("issuer", ""))' 2>/dev/null || true)
if [ "$issuer" = "$KNOTS_AUTH_URL/realms/vibesoar" ]; then ok "issuer $issuer"; else fail "issuer '${issuer:-none}', expected $KNOTS_AUTH_URL/realms/vibesoar"; fi
code=$(curl_front -s -o /dev/null -w '%{http_code}' --max-time 5 "$KNOTS_AUTH_URL/admin/" || true)
if [ "$code" = 404 ]; then ok "Keycloak admin console closed on the front door"; else fail "Keycloak admin console answers $code on $KNOTS_AUTH_URL/admin/"; fi
echo "   codes at sign-in: ${KNOTS_MFA:-on}"

# GP-008: which client address the API records. Behind a reverse proxy, the newest sign-in
# should come from a visitor, not from the proxy, Caddy or Docker's gateway (which would
# mean Caddy does not see the proxy's own address: docs/homelab.md, "Behind your own
# reverse proxy"). Addresses only, no other field of the record.
echo "-- forwarding"
if [ "${KNOTS_UPSTREAM_MODE:-off}" = on ]; then
  ok "upstream proxy: Caddy believes X-Forwarded-For from ${KNOTS_CADDY_TRUSTED_PROXIES} only"
else
  ok "no upstream proxy: Caddy believes no forwarding header"
fi
last=$(compose exec -T postgres psql -U vibesoar -d vibesoar -tAX -c \
  "SELECT coalesce(host(source_ip), '-') FROM audit_log WHERE action = 'auth.login_succeeded' ORDER BY seq DESC LIMIT 1" 2>/dev/null || true)
# Docker's gateway of the edge network (the subnet's first address, or the range's first
# on newer Docker): where the host's own connections come from.
gateway=$(docker network inspect "${KNOTS_COMPOSE_PROJECT}_edge" --format '{{range .IPAM.Config}}{{.Gateway}} {{end}}' 2>/dev/null || true)
case $last in
  '') echo "   no sign-in recorded yet" ;;
  -) warn "the newest sign-in record carries no client address (an API that does not record it)" ;;
  *)
    hit=$(python3 -I -c 'import ipaddress, sys
ip = ipaddress.ip_address(sys.argv[1])
nets = [ipaddress.ip_network(n) for n in sys.argv[2].split()]
print("yes" if any(ip in n for n in nets) else "no")' "$last" "${KNOTS_CADDY_TRUSTED_PROXIES:-} ${KNOTS_PROXY_IP} $gateway" 2>/dev/null || echo no)
    if [ "$hit" = yes ] && [ "${KNOTS_UPSTREAM_MODE:-off}" = on ]; then
      warn "the newest sign-in came from $last: the proxy, Caddy or the gateway, not the visitor"
    else
      ok "the newest sign-in came from $last"
    fi
    ;;
esac

echo "-- secrets"
scripts/homelab/check-secrets.sh || bad=1
exit "$bad"
