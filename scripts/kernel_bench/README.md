# Kernel benchmark (NB-003)

Measures long-lived sandboxed kernels before ADR 0021 builds on them: memory, tick latency, cold start, idle CPU and growth over an hour. The results and their verdicts are in [`docs/notebooks/kernel-measurements.md`](../../docs/notebooks/kernel-measurements.md).

## What it starts

Every kernel starts exactly as `vibesoar_worker.flows.sandbox` starts a flow's kernel. The benchmark imports the worker's own pieces and changes none of them:

- `python -I -m knots.sandbox run <config>` through the worker's kernel manager (zmq over Unix sockets, one zmq context per process, no heartbeat channel);
- the worker's `environment()`: empty plus the allowlist;
- the worker's `Config`, with the default `SandboxSettings` limits: `RLIMIT_AS` 1 GiB, CPU = run timeout + 5 s, file size 64 MiB, 256 open files;
- Landlock on `default_read_paths()`, the seccomp filter and the self check;
- the worker's `_release()` at the end.

The keep-alive loop is the benchmark's own. It is one notebook cell, executed once through nbclient (output discarded, no cell timeout). Over the kernel's SDK channel (one Unix socket per kernel, connected by the launcher), it answers ticks until the host says `stop`:

| Step | From | Message |
| --- | --- | --- |
| 1 | host | `{"op": "tick", "n", "request": null \| "alerts_v2"}` |
| 2 | kernel (only with a request) | `{"op": "request", "name"}` |
| 3 | host (only with a request) | the sealed page: 500 items of 3 KiB, each shaped as `ConnectorEvent` with its SHA-256 |
| 4 | kernel | `{"op": "done", "n", "events"}`, holding the id, kind, time and entity ids of each item |

A tick's round trip is timed on the host, from writing the tick to reading `done`.

"Today's fetch" is `DeclarativeConnector.fetch_events` on the shipped `defender-xdr` definition (page size 500), with the egress guard. It is sent to a local HTTP server in a separate process, which answers with the same 500 items in the product's wire format.

## Running it

```sh
scripts/kernel_bench/run.sh measure     # 35 kernels, about 3 minutes
scripts/kernel_bench/run.sh growth      # 35 kernels, 5 s ticks for one hour (--seconds N)
scripts/kernel_bench/run.sh quick       # 3 kernels, half a minute
```

`run.sh` builds `vibesoar-backend:nb-1` from the checkout if the image is missing (`KNOTS_BENCH_BUILD=1` forces a build). It then runs the benchmark in a container with these settings:

- named `knots-nb-1-bench-<mode>` (slot 1 of `docs/history/notebooks/NOTEBOOKS_BACKLOG.md`);
- `--cpus 4 --memory 7g`, the size of the homelab VMs, without swap (`--memory-swap 7g`), so a page the host swaps out cannot pass for freed memory;
- the security options compose gives the worker: Docker's defaults, the image's user 10001, no extra capabilities;
- `--network none`;
- this folder mounted read-only at `/bench`.

The result is one JSON object in `${KNOTS_BENCH_OUT:-$TMPDIR/kernel-bench-nb-1}/<mode>-<time>.json`, and the progress goes to the `.log` next to it. Both hold counts, sizes and times only.

**The check at the end** fails the script if anything is left behind:

- a kernel process that is still alive;
- a private directory with its sockets;
- host descriptors beyond the baseline (the result's `leftovers`);
- the container itself.

### On knots-test

Agents do not run it there; the user may. On the VM, from a checkout of the same commit (or with this folder copied next to `infra/`):

```sh
KNOTS_BENCH_SLOT=knots-test KNOTS_BENCH_IMAGE=knots-backend:$KNOTS_IMAGE_TAG \
  KNOTS_BENCH_CPUS=4 KNOTS_BENCH_MEMORY=7g scripts/kernel_bench/run.sh measure
```

The VM has 4 vCPU and 7 GiB in all, and the stack runs beside the benchmark. Run it when the stack is quiet, and note `uptime` before and after (`run.sh` prints both).

## The test

`tests/test_kernel_bench.py` is marked `benchmark`, so it runs only in `make py-bench`, never in `make test`. It starts three kernels on the host, runs short series, and checks:

- Landlock ABI 6 or later in every kernel;
- PSS at most 100 MiB per kernel;
- empty tick p95 at most 50 ms;
- 500-item tick p95 at most 300 ms above the fetch;
- cold start p95 at most 2 s;
- nothing left behind.

A timing threshold that is crossed is measured again, up to 3 attempts in all.

`make py-bench` collects it once `scripts/kernel_bench/tests` is in the root `pyproject.toml`'s `testpaths`. That entry belongs to the orchestrator, not to this folder; NB-003's report names it as a contract change. Until then, run it directly:

```sh
uv run pytest -m benchmark scripts/kernel_bench/tests
```
