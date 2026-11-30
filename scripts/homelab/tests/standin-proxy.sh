#!/usr/bin/env bash
# GP-008, tests only: an nginx that stands in for your own TLS-terminating reverse proxy
# (nginx proxy manager, for example) in front of the homelab's Caddy. It terminates TLS
# with a self-signed certificate for both names and forwards to Caddy's https with the
# Host header and SNI, and with X-Forwarded-For appended, as nginx proxy manager does.
#
#   scripts/homelab/tests/standin-proxy.sh start|stop|cert
#
# It joins the project's edge network at KNOTS_STANDIN_IP (default: the first address of
# KNOTS_UPSTREAM_PROXY, which must lie in KNOTS_EDGE_SUBNET outside KNOTS_EDGE_RANGE),
# listens on the public https port (KNOTS_HTTPS_PORT) and publishes it on
# 127.0.0.1:KNOTS_STANDIN_PORT (default 18943): point a browser at it with
# make homelab-smoke SMOKE_VIA=127.0.0.1:18943 SMOKE_VIA_CA=<cert>. It also joins a
# "visitors" network of its own (KNOTS_STANDIN_LAN, default 10.213.89.0/28, the stand-in
# at .3), where a test client with a fixed address reaches it under both names
# (signin_probe.py). On a real host your proxy is another machine and Caddy sees its LAN
# address; on Docker Desktop every connection from the host reaches Caddy from Docker's
# gateway, so the stand-in sits on the edge network to have an address of its own.
. "$(dirname "$0")/../lib.sh"
load_env
action=${1:-start}
name=$KNOTS_COMPOSE_PROJECT-standin-proxy
dir=$ROOT/var/homelab/standin-$KNOTS_COMPOSE_PROJECT
port=${KNOTS_STANDIN_PORT:-18943}
ip=${KNOTS_STANDIN_IP:-$(printf '%s' "${KNOTS_CADDY_TRUSTED_PROXIES:-}" | awk '{print $1}')}
image=${KNOTS_STANDIN_IMAGE:-nginx:1.28.0-alpine}
lan=${KNOTS_COMPOSE_PROJECT}_standin-lan
lan_subnet=${KNOTS_STANDIN_LAN:-10.213.89.0/28}
lan_ip=$(python3 -I -c 'import ipaddress, sys; print(ipaddress.ip_network(sys.argv[1]).network_address + 3)' "$lan_subnet")

case $action in
  start)
    [ -n "$ip" ] || die "set KNOTS_UPSTREAM_PROXY (or KNOTS_STANDIN_IP) to the stand-in's address"
    mkdir -p "$dir"
    if [ ! -s "$dir/proxy.crt" ]; then
      openssl req -x509 -newkey rsa:2048 -nodes -days 7 -subj "/CN=$KNOTS_HOSTNAME" \
        -addext "subjectAltName=DNS:$KNOTS_HOSTNAME,DNS:$KNOTS_AUTH_HOSTNAME" \
        -keyout "$dir/proxy.key" -out "$dir/proxy.crt" 2>/dev/null
      chmod 0600 "$dir/proxy.key"
      chmod 0644 "$dir/proxy.crt"
    fi
    cat >"$dir/default.conf" <<CONF
server {
    listen ${KNOTS_HTTPS_PORT:-443} ssl;
    server_name $KNOTS_HOSTNAME $KNOTS_AUTH_HOSTNAME;
    ssl_certificate /etc/nginx/standin/proxy.crt;
    ssl_certificate_key /etc/nginx/standin/proxy.key;
    location / {
        proxy_pass https://$KNOTS_PROXY_IP:443;
        proxy_ssl_server_name on;
        proxy_ssl_name \$host;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-Scheme \$scheme;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_buffer_size 16k;
        proxy_buffers 8 16k;
    }
}
CONF
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker network inspect "$lan" >/dev/null 2>&1 || docker network create --subnet "$lan_subnet" "$lan" >/dev/null
    # The key is read by nginx's master process (root) only.
    docker create --name "$name" --network "${KNOTS_COMPOSE_PROJECT}_edge" --ip "$ip" \
      -p "127.0.0.1:$port:${KNOTS_HTTPS_PORT:-443}" \
      -v "$dir/default.conf:/etc/nginx/conf.d/default.conf:ro" \
      -v "$dir/proxy.crt:/etc/nginx/standin/proxy.crt:ro" \
      -v "$dir/proxy.key:/etc/nginx/standin/proxy.key:ro" \
      "$image" >/dev/null
    docker network connect --ip "$lan_ip" "$lan" "$name"
    docker start "$name" >/dev/null
    for _ in $(seq 30); do
      curl -s -o /dev/null --max-time 2 --cacert "$dir/proxy.crt" \
        --resolve "$KNOTS_HOSTNAME:$port:127.0.0.1" "https://$KNOTS_HOSTNAME:$port/readyz" && break
      sleep 1
    done
    say "stand-in proxy $name at $ip on the edge network and $lan_ip on $lan, https on 127.0.0.1:$port (certificate $dir/proxy.crt)"
    ;;
  stop)
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker network rm "$lan" >/dev/null 2>&1 || true
    rm -rf "$dir"
    say "stand-in proxy $name removed"
    ;;
  cert) echo "$dir/proxy.crt" ;;
  lan) echo "$lan $lan_ip" ;;
  *) die "usage: standin-proxy.sh start|stop|cert|lan" ;;
esac
