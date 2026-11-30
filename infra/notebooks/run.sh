#!/usr/bin/env bash
# The KNOTS authoring container (KN-031): `make notebooks` (up) and `make notebooks-down`.
#   infra/notebooks/run.sh up|down
# up: synthetic sample batches (offline), the wheelhouse (downloaded once, then offline),
# the image (built without network), and JupyterLab on 127.0.0.1 with a fresh random
# token; prints the URL. Only capabilities/ (read-write, NB-060), the template and the samples
# (read only) are mounted: no .env, no secrets, no database, no repository history.
set -euo pipefail
cd "$(dirname "$0")/../.."

name=knots-notebooks
image=knots-notebooks:dev
port=${NOTEBOOKS_PORT:-8888}
wheels=${NOTEBOOKS_WHEELS:-vendor/notebook-wheels}
state=var/notebooks
# Outside the repository tree: prettier and ruff would check JSON files in it.
samples=${NOTEBOOKS_SAMPLES:-${XDG_CACHE_HOME:-$HOME/.cache}/knots/notebook-samples}

case ${1:-up} in
  down)
    docker rm -f "$name" > /dev/null 2>&1 && echo "Stopped $name." || echo "$name is not running."
    exit 0
    ;;
  up) ;;
  *) echo "usage: run.sh up|down" >&2; exit 2 ;;
esac

# var/ ignores itself (also used by make demo-flows).
mkdir -p "$state"
[ -f var/.gitignore ] || printf '# Local demo state (make demo-flows, make notebooks)\n*\n' > var/.gitignore

# 1. The sample batch of every source, as the TEST pipeline gives it (from seeds, offline).
uv run python infra/notebooks/samples.py "$samples"

# 2. The wheelhouse. Complete already: nothing is downloaded. Otherwise (first time, or a
#    new requirements.txt) the missing wheels come from the package index; on an
#    air-gapped machine copy $wheels from a machine that has run this.
mkdir -p "$wheels"
arch=$(uname -m)
pip_download=(uv run --with pip pip download --quiet --only-binary=:all: --dest "$wheels"
  --python-version 3.13 --implementation cp
  --platform "manylinux_2_28_$arch" --platform "manylinux_2_17_$arch"
  --platform "manylinux2014_$arch" --platform "linux_$arch" --platform any
  --requirement infra/notebooks/requirements.txt)
if ! "${pip_download[@]}" --no-index --find-links "$wheels" > /dev/null 2>&1; then
  echo "Filling the wheelhouse $wheels (needs the package index once)"
  "${pip_download[@]}"
fi
# The KNOTS SDK from this workspace (its build backend comes from the uv cache).
rm -f "$wheels"/vibesoar_knots_sdk-*.whl
uv build --quiet --offline --wheel --out-dir "$wheels" packages/knots-sdk 2> /dev/null ||
  uv build --quiet --wheel --out-dir "$wheels" packages/knots-sdk

# 3. The image, built without network from a context of these files and the wheelhouse
#    (the legacy builder has no build contexts or bind mounts). The base image must be
#    present: docker pull python:3.13.18-slim-trixie once, or docker load when air-gapped.
build=$state/build
rm -rf "$build"
mkdir -p "$build"
cp infra/notebooks/Dockerfile infra/notebooks/requirements.txt infra/notebooks/*.py "$build/"
cp -rl "$wheels" "$build/wheels" 2> /dev/null || cp -r "$wheels" "$build/wheels"
docker build --quiet --network=none -t "$image" "$build" > /dev/null
rm -rf "$build"

# 4. JupyterLab as the host user (edits in capabilities/ belong to you), read-only root file
#    system, no capabilities, limits; bound to 127.0.0.1 only.
docker rm -f "$name" > /dev/null 2>&1 || true
JUPYTER_TOKEN=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
export JUPYTER_TOKEN
docker run --detach --name "$name" \
  --user "$(id -u):$(id -g)" \
  --env JUPYTER_TOKEN \
  --publish "127.0.0.1:$port:8888" \
  --read-only --tmpfs /tmp:rw,nosuid,nodev,size=512m \
  --cap-drop ALL --security-opt no-new-privileges \
  --memory 2g --pids-limit 512 \
  --volume "$PWD/capabilities:/home/knots/work/capabilities" \
  --volume "$PWD/infra/notebooks/template:/home/knots/work/template:ro" \
  --volume "$samples:/home/knots/work/samples:ro" \
  "$image" > /dev/null

for _ in $(seq 60); do
  curl -fs -o /dev/null "http://127.0.0.1:$port/api/status?token=$JUPYTER_TOKEN" && break
  sleep 1
done
curl -fsS -o /dev/null "http://127.0.0.1:$port/api/status?token=$JUPYTER_TOKEN" || {
  echo "JupyterLab did not start; docker logs $name" >&2
  exit 1
}
echo "JupyterLab (local only, token valid until make notebooks-down):"
echo "  http://127.0.0.1:$port/lab/tree/template/detection/silver-defender-xdr.ipynb?token=$JUPYTER_TOKEN"
echo "Test a notebook on the host: make notebook-test NAME=<capability>/<stem>"
