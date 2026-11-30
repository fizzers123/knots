#!/usr/bin/env bash
# NB-003: measure long-lived sandboxed kernels inside the backend image (README.md).
#
#   scripts/kernel_bench/run.sh measure            # about 3 minutes
#   scripts/kernel_bench/run.sh growth             # one hour (--seconds N for less)
#   scripts/kernel_bench/run.sh quick              # half a minute, a smoke test
#
# Environment:
#   KNOTS_BENCH_SLOT   the isolated stack slot (default nb-1): container and image names
#   KNOTS_BENCH_IMAGE  the backend image (default vibesoar-backend:$KNOTS_BENCH_SLOT;
#                      on knots-test knots-backend:<KNOTS_IMAGE_TAG>)
#   KNOTS_BENCH_BUILD  1: build the image from this checkout first (default: only if missing)
#   KNOTS_BENCH_OUT    where the JSON result and the progress log go
#                      (default ${TMPDIR:-/tmp}/kernel-bench-$KNOTS_BENCH_SLOT)
#   KNOTS_BENCH_CPUS, KNOTS_BENCH_MEMORY  the container's share (default 4 and 7g, as the
#                      homelab VMs); swap is off for the container (--memory-swap equal to
#                      --memory), so a page the host swaps out never hides as "less RSS"
#
# The container gets the security options compose gives the worker (none beyond Docker's
# defaults: the default seccomp profile, the image's user 10001, no extra capabilities),
# and no network (the fetch baseline talks to a server on its own loopback). It is removed
# at the end; the check at the end fails the script if a kernel process, a private
# directory or socket, a descriptor or the container is left behind.
set -euo pipefail

mode=${1:-measure}
shift || true
case $mode in measure | growth | quick) ;; *)
  echo "usage: $0 measure|growth|quick [--seconds N]" >&2
  exit 64
  ;;
esac

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
slot=${KNOTS_BENCH_SLOT:-nb-1}
image=${KNOTS_BENCH_IMAGE:-vibesoar-backend:$slot}
out=${KNOTS_BENCH_OUT:-${TMPDIR:-/tmp}/kernel-bench-$slot}
name="knots-$slot-bench-$mode"
label="knots.kernel-bench=$slot"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
result="$out/$mode-$stamp.json"
progress="$out/$mode-$stamp.log"
mkdir -p "$out"

remove_container() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap remove_container EXIT INT TERM

if [ "${KNOTS_BENCH_BUILD:-0}" = 1 ] || ! docker image inspect "$image" >/dev/null 2>&1; then
  echo "build $image" >&2
  docker build -q -f "$root/infra/docker/backend.Dockerfile" -t "$image" "$root" >/dev/null
fi

echo "load before: $(cut -d' ' -f1-3 /proc/loadavg)" >&2
status=0
docker run --rm --name "$name" --label "$label" \
  --cpus "${KNOTS_BENCH_CPUS:-4}" --memory "${KNOTS_BENCH_MEMORY:-7g}" \
  --memory-swap "${KNOTS_BENCH_MEMORY:-7g}" \
  --network none \
  -v "$root/scripts/kernel_bench:/bench:ro" \
  --entrypoint python "$image" /bench/kernel_bench.py "$mode" "$@" \
  >"$result" 2>"$progress" || status=$?
echo "load after: $(cut -d' ' -f1-3 /proc/loadavg)" >&2

# -- the check: nothing left behind --------------------------------------------------------
remove_container
problems=()
if [ -n "$(docker ps -aq --filter "label=$label" --filter "name=$name")" ]; then
  problems+=("container $name still exists")
fi
if ! python3 -I -c '
import json, sys
result = json.load(open(sys.argv[1]))
left = result.get("leftovers")
if left is None or left:
    print("leftovers:", left)
    sys.exit(1)
' "$result"; then
  problems+=("the run left kernels, directories, sockets or descriptors behind (or did not finish)")
fi
if [ "$status" -ne 0 ]; then
  problems+=("the benchmark exited with $status (log: $progress)")
fi
if [ ${#problems[@]} -gt 0 ]; then
  printf 'kernel_bench: %s\n' "${problems[@]}" >&2
  exit 1
fi
echo "kernel_bench: $mode done, nothing left behind: $result" >&2
