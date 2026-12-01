# Kernel measurements (NB-003)

ADR 0021 section 4 keeps Bronze, requests and Gold notebooks in long-lived sandboxed kernels. It estimated "about 60 MiB each, about 1.8 GiB at most". This page measures those kernels before wave J1 builds on them: memory, tick round trip, cold start, idle CPU, and growth over one hour. The benchmark is [`scripts/kernel_bench/`](../../scripts/kernel_bench/README.md).

**Verdict: every threshold of NB-003 is within.** The run needs no stop.

## Thresholds

| Threshold (NB-003 "Stop and ask") | Measured | Verdict |
| --- | --- | --- |
| Total PSS of the 35 kernels at most 2.5 GiB | 1,454 MiB (1.42 GiB) after 1,000 ticks; 1,434 MiB idle | within |
| One kernel at most 100 MiB | PSS 41.6 MiB at most, RSS 58.8 MiB at most | within |
| Empty tick p95 at most 50 ms | 0.11 ms (p50 0.06, p99 0.16) | within |
| 500-item tick p95 at most 300 ms above today's fetch of the same page | tick p95 4.33 ms; fetch p95 24.08 ms (the tick is 19.75 ms *below* the fetch) | within |
| Cold start p95 at most 2 s | 0.90 s (p50 0.81 s) | within |
| Idle CPU of all kernels at most 10 % of one vCPU | 0.77 % of one vCPU (35 kernels together) | within |
| RSS growth at most 10 % in one hour | none: RSS 2,050.9 → 2,050.4 MiB in the quiet first 30 minutes; PSS 1,454.3 → 1,437.7 MiB (−1.1 %) over the hour; RSS fell 26 % in the last minutes when a busy host reclaimed shared library pages (see "Growth") | within |
| No descriptor growth in one hour | 60 per kernel at every sample (2,100 in all); the kernel host steady at 432 | within |

The 500-item threshold holds under both readings:

- **Literal reading.** The tick p95 must be at most the fetch p95 plus 300 ms, so at most 324 ms. It is 4.33 ms.
- **Additive reading.** In ADR 0021 the broker still fetches the page, and the tick comes on top of the fetch. The tick alone must then be at most 300 ms. It is 4.33 ms here, and 20.8 ms p95 when all 17 intake kernels tick at the same moment.

## Method

### The kernels

Each kernel starts exactly as `vibesoar_worker.flows.sandbox` starts a flow's kernel. The benchmark imports the worker's own functions and changes none of them:

- **Launch:** `python -I -m knots.sandbox run <config>`, through the worker's kernel manager (zmq over Unix sockets, the process's one zmq context, no heartbeat channel).
- **Environment:** the worker's `environment()`, which is empty plus the allowlist.
- **Limits:** the worker's `Config` with today's `SandboxSettings` defaults: `RLIMIT_AS` 1 GiB, `RLIMIT_CPU` 95 s (run timeout + 5 s), file size 64 MiB, 256 open files, no core dumps.
- **Confinement:** Landlock on `default_read_paths()` (ABI 7 in every kernel), the seccomp filter and the self check. The launcher reported `ready` for every kernel.
- **Release:** the worker's `_release()`.

The keep-alive loop is the benchmark's own. NB-010 will build the SDK for ticks.

- It is one notebook cell, executed once through nbclient (output discarded, no cell timeout).
- It greets the host with the run token over the kernel's SDK channel: one Unix socket per kernel, connected by the launcher before any notebook code.
- It then answers ticks until the host says `stop`. The kernel asks and the host answers, strictly in turn, as in `knots.protocol`.

There are two kinds of tick:

- **Empty tick:** `tick` from the host, `done` from the kernel.
- **500-item tick:** `tick` from the host, then the kernel's `request` for `alerts_v2`. The host answers with one sealed page: 500 items of 3 KiB, 1.50 MB on the wire, each item shaped as `ConnectorEvent` with its payload's SHA-256 (ND2, ND3). The kernel then sends `done` with the id, kind, time and entity ids of every item, which is what the intake needs to commit the batch (ND5).

The host times each tick from writing `tick` to reading `done`. The first 5 ticks of each series are a warm-up and are not counted. Percentiles are nearest rank.

The intake, requests and Gold kernels run the same loop, so they differ only by name. What a real notebook adds on top (its own data, its imports from the standard library and `knots`) is bounded by `RLIMIT_AS`. One kernel's virtual size after 50 page ticks was 235 MiB of the 1 GiB limit.

### Today's fetch

Today's fetch is `DeclarativeConnector.fetch_events` on the shipped `connectors/defender-xdr` definition (page size 500), as the signal intake calls it:

- through `RequestBroker` with the egress guard and `HttpTransport`;
- with one transport reused across fetches, as the intake's is;
- against a local HTTP server in its own process, which answers with the same 500 items in Defender XDR's wire format (1.49 MB).

The fetch includes everything the broker does today: HTTP, JSON parsing, the envelope, the paging check and the record mapping to 500 `ConnectorEvent`s. It does not include the database write of the seal (NB-012); LY-011's Bronze budget covers that write.

### The phases (`run.sh measure`)

1. Start 35 kernels one after another: 17 intake, 12 requests and 6 Gold. Each cold start runs from creating the private directory until the first empty tick is answered. That gives 35 samples.
2. Wait 10 s, then sample PSS (`/proc/<pid>/smaps_rollup`), RSS, descriptors and threads of each kernel: **idle**.
3. Measure **idle CPU** as `utime + stime` of all 35 kernels over a 60 s window without ticks.
4. Run 100 empty ticks on each kernel in turn while the others idle: 3,500 samples.
5. Run 20 500-item ticks on each kernel in turn: 700 samples.
6. Run 200 fetches through `DeclarativeConnector`.
7. Informational: 10 rounds in which all 17 intake kernels tick with a page at the same moment.
8. Run 1,000 ticks with a 500-item page on every kernel, 4 kernels at a time. Wait 10 s, then sample again: **after 1,000 ticks**. Each kernel had 1,131 to 1,141 ticks by then.
9. Stop every kernel, then run the leftover check: no kernel process, no private directory or socket, and no host descriptor beyond the baseline.

### The growth (`run.sh growth`)

The growth run uses the same 35 kernels, each ticked every 5 s with a 500-item page. The ticks are spread evenly over the 5 s.

- After 1 minute of warm-up (12 ticks), the baseline of each kernel's RSS, PSS and descriptors is taken.
- The run then lasts one hour, sampled every minute, with the same leftover check at the end.
- Every tick carries a full page, which is harsher than a real intake: most of its polls return few items or none.

### The machine

- **Host:** a 32-thread desktop under WSL2 (a 6.18 kernel), 23 GiB.
- **Container:** the benchmark ran inside the backend image built from this commit (tagged `knots-backend:nb-1` by the image names of OS-014), with Python 3.13.18:
  - `--cpus 4 --memory 7g` (cgroup `cpu.max 400000 100000`, `memory.max 7516192768`), the size of the homelab VMs; the counted growth run and the second measurement also had `--memory-swap 7g` (no swap);
  - the security options compose gives the worker, which are Docker's defaults: the default seccomp profile, user 10001, no extra capabilities;
  - `--network none`, since the fetch's server is on the container's loopback.

**Load.** Other agents use this PC.

- Measurement run: load average 2.75 before and 2.76 after (on 32 logical CPUs). The machine was quiet, and no threshold was near its limit.
- Second measurement run, to check the numbers repeat: load 1.38 before and 3.03 after. Every figure was within 5 % of the first run (table below).
- Growth run: load 3.03 at the start and 12.63 at the end. For its last half hour, other agents' `make check` ran on the PC (load 12 to 15). That load reclaimed shared pages (see "Growth") and spread the tick latencies. It did not change PSS, the private heap or descriptors.
- An earlier growth run is not counted. It ran while this issue's own `make check` loaded the PC, and the container still had swap. RSS fell by 24 % and PSS by 4.8 %, more than reclaimed shared pages explain, so the host most likely swapped out private pages too. That run did not sample `VmSwap`, and a fall like that hides any growth. The counted run therefore disables swap for the container (`--memory-swap` equal to `--memory`) and samples `VmSwap`. The benchmark now also records `RssAnon` (the private heap), which a leak would raise.

## Numbers

### Memory (35 kernels, MiB)

| | PSS total | RSS total | PSS per kernel | RSS per kernel | Descriptors | Threads |
| --- | --- | --- | --- | --- | --- | --- |
| Idle | 1,433.7 | 2,029.3 | 40.9 – 41.0 | 57.8 – 58.2 | 60 | 12 |
| After 1,000 ticks | 1,454.4 | 2,050.2 | 41.5 – 41.6 | 58.4 – 58.8 | 60 | 12 |

- The three kinds do not differ: intake, requests and Gold each average PSS 41.0 MiB idle and 41.5 to 41.6 MiB after the ticks.
- Only about 17 MiB per kernel is shared (RSS minus PSS). The rest is the interpreter's and ipykernel's own heap, so PSS is the figure to budget.
- The kernel host holds 12 descriptors per kernel (420 for 35) and about 0.4 MiB of RSS per kernel.

### Latency (ms)

| Series | n | p50 | p95 | p99 | max |
| --- | --- | --- | --- | --- | --- |
| Cold start (first tick answered) | 35 | 811.0 | 895.6 | 913.3 | 913.3 |
| Empty tick | 3,500 | 0.06 | 0.11 | 0.16 | 0.46 |
| 500-item tick | 700 | 3.75 | 4.33 | 5.00 | 6.35 |
| Today's fetch, `DeclarativeConnector` | 200 | 22.08 | 24.08 | 101.18 | 123.08 |
| 500-item tick, 17 intake kernels at once | 170 | 17.23 | 20.80 | 22.02 | 22.36 |

The second measurement run gave:

- PSS 1,454.5 MiB after the ticks;
- empty tick p95 0.10 ms;
- 500-item tick p95 4.39 ms;
- fetch p95 23.56 ms;
- cold start p95 0.88 s;
- idle CPU 0.73 % of one vCPU;
- aligned burst p95 24.0 ms.

### CPU

- **Idle:** 0.46 CPU seconds in 60 s for all 35 kernels together, which is 0.77 % of one vCPU.
- **Under load:** 1,000 page ticks on 35 kernels, 4 at a time, took 51.6 s. After about 1,140 ticks a kernel had used 5.0 CPU seconds in all, its start included.

### Growth over one hour

This run had 35 kernels, each with a 500-item page every 5 s: 733 ticks per kernel and 25,620 ticks in all, with no error. The container had no swap.

| Minute | RSS total (MiB) | PSS total (MiB) | Swap | Kernel descriptors | Kernel host RSS (MiB) | Kernel host descriptors |
| --- | --- | --- | --- | --- | --- | --- |
| 1 (baseline) | 2,050.9 | 1,454.3 | 0 | 2,100 | 160.4 | 432 |
| 31 | 2,050.4 | 1,454.3 | 0 | 2,100 | 162.2 | 432 |
| 54 | 1,761.0 | 1,445.4 | 0 | 2,100 | 151.9 | 432 |
| 56 to 60 | 1,505.5 | 1,437.7 | 0 | 2,100 | 141.6 | 432 |

- **Descriptors** did not grow: 60 in every kernel at every minute, and 432 in the kernel host.
- **Memory** did not grow either. For the first 31 minutes RSS and PSS were flat to 0.1 MiB.
- **The drop near the end.** When the PC became busy (load 12 to 15), RSS fell by 545 MiB, about 15.6 MiB per kernel, while PSS fell by only 16.6 MiB in all. A drop in RSS that barely moves PSS is the host reclaiming file-backed library pages that the 35 kernels share. RSS counts those pages in full in every process, while PSS divides them by 35. It is not a heap that shrank or grew.
- **The verdict** therefore rests on PSS and the flat first half hour: no growth, against a threshold of 10 %.
- **Tick latency over the hour:** p50 5.07 ms, p95 11.25 ms, p99 24.5 ms, max 364 ms. The tail comes from the busy last half hour; it is informational only.
- **Cold start** at the beginning of this run: p50 0.77 s, p95 0.82 s.

## Findings for the issues that build on this

- **`RLIMIT_CPU` is cumulative** (NB-014). Today's sandbox sets run timeout + 5 s = 95 CPU seconds for the kernel's whole life. That suits a run of seconds, but not a kernel that lives 24 h:
  - at this benchmark's load (a 500-item page every 5 s) a kernel used 5.6 CPU seconds in the growth hour, start included, so it reaches 95 s after about 17 hours and is killed with `SIGXCPU` before the 24 h restart;
  - a heavier notebook reaches it sooner.
  
  The kernel host needs a CPU budget of its own for long-lived kernels, sized for the 24 h restart. A per-tick time budget must be enforced by the host, with the tick timeout and "two missed ticks", as ADR 0021 section 4 says.
- **Descriptors** (NB-014). Each kernel holds 60 of its 256 open files. The kernel host holds 12 per kernel, against the worker's soft limit of 1,048,576 in the image and `VIBESOAR_FLOWS_FD_RESERVE` 128. The fd budget guard of `vibesoar_worker.flows.metrics` stays meaningful.
- **Cold start** (NB-014, NB-015). It is 0.81 s at p50 and 0.90 s at p95. A requests kernel stopped after 15 minutes idle therefore costs about one second on the next lookup, as ADR 0021 expects. Starting all 35 one after another takes about 30 s, so the kernel host should start intake kernels in parallel or lazily at worker start.
- **Memory** (ADR 0021 amendment). The estimate of 60 MiB per kernel holds for RSS (58 MiB). The budgetable PSS is 41 MiB. 35 kernels need 1.42 GiB, about 20 % of a 7 GiB homelab VM. ND6's single kernel host keeps it at that, whatever the number of worker processes.
- **Aligned polls** (NB-021). When 17 intake kernels tick at the same moment, the p95 is 20.8 ms against 4.3 ms when they are spread out. The host serialises their pages. Spreading the ticks over the interval, as the growth run does, keeps each tick at the single-kernel figure.

## Running it on knots-test

Agents do not run it there; the user may. On the VM, from a checkout of the deployed commit, or with `scripts/kernel_bench/` copied next to `infra/`:

```sh
KNOTS_BENCH_SLOT=knots-test KNOTS_BENCH_IMAGE=knots-backend:$KNOTS_IMAGE_TAG \
  scripts/kernel_bench/run.sh measure            # about 3 minutes
KNOTS_BENCH_SLOT=knots-test KNOTS_BENCH_IMAGE=knots-backend:$KNOTS_IMAGE_TAG \
  scripts/kernel_bench/run.sh growth             # one hour
```

- The container takes `--cpus 4 --memory 7g`, which is the whole VM. Run it when the stack is quiet, and compare the load printed before and after.
- The results go to `$TMPDIR/kernel-bench-knots-test/`. They hold counts, sizes and times only.
- The script fails if a kernel, a private directory, a socket, a descriptor or the container is left behind.
