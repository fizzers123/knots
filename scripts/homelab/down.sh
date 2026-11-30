#!/usr/bin/env bash
# make homelab-down (LV-050): stop and remove the containers; the data volumes stay.
#   PURGE=yes  also delete the volumes (database, Caddy's CA, tokens) and the two images.
. "$(dirname "$0")/lib.sh"
load_env
if [ "${PURGE:-no}" = yes ]; then
  say "down with volumes and images: $KNOTS_COMPOSE_PROJECT"
  compose --profile reset down -v --remove-orphans
  docker image rm "knots-backend:$KNOTS_IMAGE_TAG" "knots-web:$KNOTS_IMAGE_TAG" 2>/dev/null || true
  rm -f "$CA_FILE"
else
  say "down (volumes kept): $KNOTS_COMPOSE_PROJECT"
  compose --profile reset down --remove-orphans
fi
