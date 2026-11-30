#!/usr/bin/env bash
# make homelab-build (LV-050): build knots-backend and knots-web with this env file's tag
# (and knots-editor with KNOTS_EDITOR=on, NB-073) and pull the other images (PostgreSQL, Keycloak, Caddy) unless they are here already.
. "$(dirname "$0")/lib.sh"
load_env
say "check that every file the images copy is readable (AN-087)"
python3 -I scripts/homelab/readable_context.py || die "refused: a copied file is not readable by every user (see above)"
say "build knots-backend:$KNOTS_IMAGE_TAG and knots-web:$KNOTS_IMAGE_TAG"
compose build migrate web
if editor_on; then
  # NB-073: from the pinned, verified inputs (vendor/editor), with no network in the build;
  # KNOTS_EDITOR_OFFLINE=yes never downloads (an air-gapped host with a copied cache).
  say "build $KNOTS_EDITOR_IMAGE (the notebook editor)"
  infra/editor/build.sh $([ "${KNOTS_EDITOR_OFFLINE:-no}" = yes ] && echo --offline)
fi
for image in $(compose --profile reset config --images | sort -u); do
  case $image in knots-backend:* | knots-web:* | knots-editor:*) continue ;; esac
  if docker image inspect "$image" >/dev/null 2>&1; then
    echo "present: $image"
  else
    docker pull "$image"
  fi
done
say "images ready"
