#!/usr/bin/env bash
# The editor image (NB-073, ADR 0022 E1, E6), built offline from pinned inputs.
#   infra/editor/build.sh [--offline]
#   KNOTS_EDITOR_IMAGE   the tag to build (default vibesoar-editor:dev)
#   KNOTS_EDITOR_VENDOR  the vendored cache (default vendor/editor, git-ignored)
# 1. The pinned files (code-server, the .vsix files) into the cache, each checked against
#    its SHA-256 in inputs.toml; nothing is downloaded when the cache is complete, and
#    --offline never downloads.
# 2. The wheelhouse for requirements.txt (hashes required), the same way, and the KNOTS SDK
#    and contracts wheels from this workspace.
# 3. The build context (every file verified again) and `docker build --network=none`.
# 4. The SBOM: reports/sbom-editor.cdx.json, and the same file in the image.
# On an air-gapped host: copy the cache from a host that ran this, `docker load` the base
# image, then run with --offline.
set -euo pipefail
cd "$(dirname "$0")/../.."

offline=no
[ "${1:-}" = --offline ] && offline=yes
image=${KNOTS_EDITOR_IMAGE:-vibesoar-editor:dev}
vendor=${KNOTS_EDITOR_VENDOR:-vendor/editor}
wheels=$vendor/wheels
build=var/editor/build
base=$(python3 -I -c 'import tomllib; print(tomllib.load(open("infra/editor/inputs.toml", "rb"))["base"]["image"])')

echo "== editor: pinned inputs"
python3 -I infra/editor/editor_inputs.py fetch --vendor "$vendor" $([ $offline = yes ] && echo --offline)

echo "== editor: wheelhouse"
mkdir -p "$wheels"
pip_download=(uv run --with pip pip download --quiet --only-binary=:all: --dest "$wheels"
  --python-version 3.13 --implementation cp
  --platform manylinux_2_28_x86_64 --platform manylinux_2_17_x86_64
  --platform manylinux2014_x86_64 --platform linux_x86_64 --platform any
  --require-hashes --requirement infra/editor/requirements.txt)
if ! "${pip_download[@]}" --no-index --find-links "$wheels" > /dev/null 2>&1; then
  [ $offline = no ] || { echo "editor: the wheelhouse $wheels is incomplete (--offline)" >&2; exit 1; }
  echo "filling $wheels (needs the package index once)"
  "${pip_download[@]}"
fi
rm -f "$wheels"/vibesoar_knots_sdk-*.whl "$wheels"/vibesoar_contracts-*.whl
for package in packages/knots-sdk packages/contracts; do
  uv build --quiet --offline --wheel --out-dir "$wheels" "$package" 2> /dev/null ||
    { [ $offline = no ] && uv build --quiet --wheel --out-dir "$wheels" "$package"; }
done

echo "== editor: image $image (no network)"
docker image inspect "$base" > /dev/null 2>&1 ||
  { echo "editor: the base image $base is not here: docker pull (or docker load) it once" >&2; exit 1; }
mkdir -p var/editor reports
[ -f var/.gitignore ] || printf '# Local state\n*\n' > var/.gitignore
python3 -I infra/editor/editor_inputs.py context "$build" --vendor "$vendor" --wheels "$wheels"
# NB-075: KNOTS_EDITOR_CLAUDE_ORG_UUID restricts Claude sign-in to the bank's organisation.
if [ -n "${KNOTS_EDITOR_CLAUDE_ORG_UUID:-}" ]; then
  python3 -I infra/editor/claude/knots_claude/organisation.py "$KNOTS_EDITOR_CLAUDE_ORG_UUID" \
    "$build/claude/managed-settings.d/50-organisation.json"
fi
docker build --quiet --network=none --tag "$image" "$build" > /dev/null
cp "$build/sbom.cdx.json" reports/sbom-editor.cdx.json
rm -rf "$build"
echo "-- extensions (assistant off):"
docker run --rm --network=none --entrypoint cat "$image" /opt/knots-editor/extensions.txt
echo "-- extensions (assistant on, NB-075):"
docker run --rm --network=none --entrypoint cat "$image" /opt/knots-editor/extensions-ai.txt
echo "== editor: built $image; SBOM reports/sbom-editor.cdx.json"
