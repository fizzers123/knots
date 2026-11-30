#!/usr/bin/env bash
# make homelab-ca (LV-050): export Caddy's root certificate and show how to trust it.
#   scripts/homelab/ca.sh [export|trust-nss [HOME]|untrust-nss [HOME]]
# trust-nss adds it to the NSS database of HOME (default $HOME: Chromium, Chrome and the
# Playwright operators on Linux read $HOME/.pki/nssdb). Needs certutil (libnss3-tools).
. "$(dirname "$0")/lib.sh"
load_env
action=${1:-export}
nick="KNOTS homelab CA ($KNOTS_COMPOSE_PROJECT)"
nss() { echo "sql:${1:-$HOME}/.pki/nssdb"; }
case $action in
  export)
    [ "${KNOTS_TLS:-internal}" = internal ] || die "KNOTS_TLS is your own certificate: nothing to export"
    export_ca || die "could not read the root certificate (is caddy running? make homelab-up)"
    fingerprint=$(openssl x509 -in "$CA_FILE" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2 || true)
    cat <<MSG
Root certificate: $CA_FILE
SHA-256 fingerprint: ${fingerprint:-install openssl to show it}

Trust it on every client (compare the fingerprint after copying):
  Linux (system, curl):  sudo cp $(basename "$CA_FILE") /usr/local/share/ca-certificates/knots-homelab-ca.crt && sudo update-ca-certificates
  Linux (Chrome):        certutil -d sql:\$HOME/.pki/nssdb -A -t C,, -n "$nick" -i $(basename "$CA_FILE")
  Firefox:               Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import
  macOS:                 sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain $(basename "$CA_FILE")
  Windows (admin shell): certutil -addstore -f Root $(basename "$CA_FILE")
This host's Playwright operators: make homelab-reset trusts it in \$HOME/.pki/nssdb itself.
MSG
    ;;
  trust-nss)
    command -v certutil >/dev/null || die "certutil is missing: sudo apt install libnss3-tools"
    [ -s "$CA_FILE" ] || export_ca || die "no root certificate"
    db=$(nss "${2:-}")
    mkdir -p "${db#sql:}"
    [ -f "${db#sql:}/cert9.db" ] || certutil -d "$db" -N --empty-password
    certutil -d "$db" -D -n "$nick" >/dev/null 2>&1 || true
    certutil -d "$db" -A -t "C,," -n "$nick" -i "$CA_FILE"
    echo "trusted in ${db#sql:}: $nick"
    ;;
  untrust-nss)
    command -v certutil >/dev/null || die "certutil is missing"
    certutil -d "$(nss "${2:-}")" -D -n "$nick" 2>/dev/null && echo "removed: $nick" || echo "not present: $nick"
    ;;
  *) die "usage: ca.sh [export|trust-nss [HOME]|untrust-nss [HOME]]" ;;
esac
