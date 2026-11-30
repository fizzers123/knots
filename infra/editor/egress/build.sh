#!/bin/sh
# Build the editor's egress proxy image offline and write its SBOM (NB-075).
#   infra/editor/egress/build.sh     KNOTS_EGRESS_IMAGE sets the tag (vibesoar-editor-egress:dev)
# The base image is the editor's (python:3.13.18-slim-trixie); it must be present locally
# (infra/editor/build.sh needs it too). Nothing is downloaded: --network=none.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
image=${KNOTS_EGRESS_IMAGE:-vibesoar-editor-egress:dev}
base=python:3.13.18-slim-trixie
docker image inspect "$base" >/dev/null 2>&1 ||
  { echo "the base image $base is not here: docker pull it (or docker load it) first" >&2; exit 1; }
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
cp "$here/Dockerfile" "$here/egress_proxy.py" "$here/allowlist.toml" "$context/"
docker build --network=none --pull=false -t "$image" "$context"
python3 -I "$here/egress_proxy.py" sbom "$root/reports/sbom-editor-egress.cdx.json" "$image"
echo "built $image; SBOM reports/sbom-editor-egress.cdx.json"
