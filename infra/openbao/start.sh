#!/bin/sh
# Entrypoint of the compose service openbao (FT-060 step 2), demo only. Runs as root in the
# unmodified OpenBao image, then hands over to the image's own entrypoint (the arguments),
# which drops to the user openbao (su-exec).
#
# On the first start (empty storage) it generates, each into its own volume:
# - the static seal key: 32 random bytes as 64 hex characters (openbao.hcl, seal "static");
# - the bootstrap role's secret id (knots-seeder), which the self-initialisation reads once.
# Both are mode 0400, owned by openbao, and never printed. On every later start both must
# exist: a missing or empty one stops the start, because a new seal key would leave the
# storage unreadable and a new secret id would not match the one OpenBao holds.
set -eu

seal_dir=${KNOTS_OPENBAO_SEAL_DIR:-/openbao/seal}
seeder_dir=${KNOTS_OPENBAO_SEEDER_DIR:-/openbao/seeder}
data_dir=${KNOTS_OPENBAO_DATA_DIR:-/openbao/file}
owner=${KNOTS_OPENBAO_OWNER:-openbao:openbao}

random_hex() {
  head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n'
}

fresh=no
if [ -z "$(ls -A "$data_dir" 2>/dev/null)" ]; then
  fresh=yes
fi

for file in "$seal_dir/unseal.key" "$seeder_dir/secret-id"; do
  if [ -s "$file" ]; then
    continue
  fi
  if [ -e "$file" ] || [ "$fresh" != yes ]; then
    echo "openbao start: $file is missing or empty but the storage is not fresh; refusing to generate a new one (docs/runbook.md section 8.4)" >&2
    exit 1
  fi
  dir=$(dirname "$file")
  tmp="$dir/.$(basename "$file").tmp"
  (umask 077 && random_hex > "$tmp")
  mv "$tmp" "$file"
  echo "openbao start: generated $(basename "$file") (demo only)"
done

for dir in "$seal_dir" "$seeder_dir"; do
  chown -R "$owner" "$dir"
  chmod 0700 "$dir"
done
chmod 0400 "$seal_dir/unseal.key" "$seeder_dir/secret-id"

exec "$@"
