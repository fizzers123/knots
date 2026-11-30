#!/usr/bin/env bash
# make homelab-export-images / homelab-import-images (LV-050, H5): every image of the
# homelab stack as one archive, for a host without internet.
#   images.sh export [FILE]   default var/homelab/knots-images-<tag>.tar.gz
#   images.sh import FILE
. "$(dirname "$0")/lib.sh"
load_env
action=${1:?usage: images.sh export [FILE] | import FILE}
file=${2:-var/homelab/knots-images-$KNOTS_IMAGE_TAG.tar.gz}
case $action in
  export)
    mapfile -t images < <(compose --profile reset config --images | sort -u)
    for image in "${images[@]}"; do docker image inspect "$image" >/dev/null 2>&1 || die "missing image $image: make homelab-build"; done
    mkdir -p "$(dirname "$file")"
    say "export ${#images[@]} images to $file"
    docker save "${images[@]}" | gzip >"$file"
    (cd "$(dirname "$file")" && sha256sum "$(basename "$file")" | tee "$(basename "$file").sha256")
    ;;
  import)
    [ -f "$file" ] || die "no $file"
    if [ -f "$file.sha256" ]; then
      (cd "$(dirname "$file")" && sha256sum -c "$(basename "$file").sha256") || die "checksum mismatch"
    fi
    gunzip -c "$file" | docker load
    ;;
  *) die "usage: images.sh export [FILE] | import FILE" ;;
esac
