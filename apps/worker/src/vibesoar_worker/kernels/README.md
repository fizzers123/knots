# Kernel host (`vibesoar_worker.kernels`, NB-014)

The long-lived sandboxed kernels of ADR 0021 section 4: one per enabled PROD intake notebook (`intake:<source>`), one per requests notebook (`requests:<source>`, started at its first call), one per Gold notebook (`gold:<capability>`, NB-034). ND6: one worker process holds a kernel's lease and runs it; every other process (and the API, NB-022) calls it through `kernel_calls`.

**The switch: `VIBESOAR_KERNELS_ENABLED`, default `false`.** With the default nothing starts a kernel, takes a lease or serves a kernel call: wave J1 changes no runtime behaviour. The worker's `__main__` does not start a host; NB-021 wires `build_host` behind this switch and `VIBESOAR_CONNECTOR_SOURCE=notebooks`.

| Module | What |
| --- | --- |
| `settings.py` | `VIBESOAR_KERNELS_*` and why each default |
| `spec.py` | `KernelSpec` (a PROD notebook version, its kernel id), `KernelCatalog`, `StaticCatalog`, `DirectoryCatalog` |
| `tick.py` | `TickRequest`, `TickPort` (the caller's side: broker, stores), `TickOutcome`, codes |
| `channel.py` | the host's end of the kernel's channel: every notebook call checked again |
| `process.py` | one sandboxed kernel process: start, tick, stop, RSS, descriptors |
| `restart.py` | when a kernel is replaced or restarted, the backoff |
| `lease.py` | the advisory lock plus heartbeat of `kernel_leases` |
| `host.py` | `KernelHost`: the catalog poll, leases, one task and queue per kernel, kernel calls, status |
| `metrics.py` | `knots_kernels_running{kind}`, `knots_kernel_restarts_total{kernel,reason}`, `knots_kernel_tick_seconds`, `knots_kernel_rss_bytes{kernel}`, `knots_kernel_ticks_total{kind,outcome}` |
| `runtime.py` | `build_host` (the wiring, `None` with the switch off), `call_tick` |
| `schedule.py` | ticks the host makes itself (`metadata.knots.schedule`, 5 s to 24 h, NB-034): `Scheduler`, `every_seconds`, `knots_scheduled_ticks_total{kind,outcome}` |
| `__main__.py` | `python -m vibesoar_worker.kernels serve|tick` for the isolated stack and operators |

## The sandbox (mode `kernel`)

`python -I -m knots.sandbox kernel <config>`, with `knots.kernel.serve` as the loop; no ipykernel, no nbclient, no zmq:

- the run mode's confinement: resource limits, Landlock ABI 6 or later (else the launcher fails closed), seccomp without `bind` and `listen` (stricter than the run mode: no kernel binds a socket), the self check (an IP socket and a `/proc` read must fail);
- the flow sandbox's environment allowlist (`flows.sandbox.environment`), which `serve` empties before the notebook's first line;
- `RLIMIT_AS` `VIBESOAR_KERNELS_MEMORY_MB` (512), `RLIMIT_CPU` `VIBESOAR_KERNELS_CPU_SECONDS` (3600, the kernel's own budget for its 24 h life; NB-003 found the run mode's 95 s would end a kernel after about 17 h), the flow sandbox's file size, 256 descriptors;
- a private directory (0700) with the notebook, the config and the socket; the socket takes exactly one connection.

Measured here: a start takes about 30 ms to the first tick (NB-003 measured 0.8 s with ipykernel), RSS about 20 MiB, 4 descriptors in the kernel; an empty tick well under a millisecond.

## A tick

A caller asks `KernelHost.tick(kernel_id, TickRequest(...), timeout=..., port=...)`:

- intake: `events` (with `since`) or `inventory`; requests: `query` (kind and params); Gold: `schedule`. Anything else is `operation_refused`;
- the host answers the kernel's waiting `next` with the tick; until the kernel's next `next`, every call belongs to the tick and is checked by the host again (`channel.py`): the kind's operations only, declared request names, declared datasets, the tick budget (`TICK_BUDGETS`), the message sizes (`MESSAGE_LIMITS`), one answer citing only ids this tick fetched. A guardrail refusal (`knots.protocol.REFUSAL_CODES`: `seal_failed`, `cursor_ahead`, `request_undeclared`, `budget_exhausted`, ...) fails the tick even when the notebook catches it. A broker outage (`unavailable`, `timeout`, ...) is the notebook's to handle;
- the port does the work: `fetch` (the broker, sealing first), `advance` (may refuse `cursor_ahead`), `read`, `emit_record`. The base `TickPort` refuses all of them;
- the outcome: `done`, `failed` (with the notebook's summary: type, cell, line, code; never a message) or `not_run` with a code (`kernel_busy`, `kernel_unavailable`, `kernel_stopped`, `tick_timeout`, `kernel_lost`, `lease_lost`, `operation_refused`), plus the proposed cursor, the answer, the fetched ids and the port's `summary()`.

The tick's timeout is the caller's; without one, an intake tick has `VIBESOAR_SIGNALS_READ_TIMEOUT_SECONDS` (today's fetch timeout), others `VIBESOAR_KERNELS_TICK_TIMEOUT_SECONDS`. A missed tick returns `tick_timeout` at once; the kernel's late calls in that tick are answered `no_tick` until it finishes.

## Restarts and limits

- two missed ticks in a row, RSS over `VIBESOAR_KERNELS_RSS_LIMIT_MB` (256), a `MemoryError` tick, a crash or a broken protocol: kill, restart after a backoff (1 s doubling to 60 s, reset by the next answered tick);
- a new PROD version, a rollback (a lower version), the daily restart (`VIBESOAR_KERNELS_RESTART_HOURS`, 24, on the host's injected clock): a new process at once, the old one told `stop`; a call in progress finishes on the old process first;
- a kernel that leaves the catalog (a stopped source) stops, and its lease is given back;
- a requests kernel stops after `VIBESOAR_KERNELS_IDLE_MINUTES` (15) without a call; one call at a time, at most `VIBESOAR_KERNELS_QUEUE` (4) waiting, beyond it `kernel_busy` at once (every kind has the queue);
- a start is refused as `fd_budget` near the worker's descriptor limit (`VIBESOAR_FLOWS_FD_RESERVE`).

## The lease

`kernel_leases` (migration 0027) plus a session-level advisory lock `pg_try_advisory_lock(0x4B4E4F54, <32 bits of SHA-256 of the kernel id>)` on one connection per process:

- a lease is taken only with the lock; with it, another holder's row belongs to an ended session and is replaced, so a dead holder's kernels move within one poll, not after the 15 s TTL;
- the heartbeat runs on the same connection every `VIBESOAR_KERNELS_HEARTBEAT_SECONDS` (3). A failed or slow heartbeat (twice the interval), a missing row or a lost connection loses the lease; the host kills those kernels at once. A lease whose last heartbeat is older than the TTL less one interval is no longer used for a tick;
- the call queue can tell first (`claim` or an answer refused: this process is not the row's live holder). Then the host stops the kernel and the leases forget it in the same step (`PostgresLeases.forfeit`), and its lock is given back on the same session; a session that fails there has ended, so every lease goes. The next poll takes the kernel only with its lock again, never from memory;
- one view: `held()`, `status()` and `statuses()` list only leases that are held and still valid. A tick for a kernel not held here goes through `kernel_calls`; one held whose last heartbeat is too old waits within its timeout for the next heartbeat to confirm it (a local tick) or lose it (the queue), never `lease_lost` at once;
- closing (`PostgresLeases.aclose`, NB-014c) leaves no row of this holder. It stops the heartbeat between two statements, never in one (a cancelled statement invalidates the connection, and the releases would then find no session; that left rows behind before NB-014c), deletes the rows of the leases it holds, ends the session, and then deletes the rows of leases it lost while their row still names it (a failed or slow heartbeat, a forfeit, a failed release), each only with its lock and on a session of its own (`kernels.lease_swept`). A session that holds that lock keeps its row; the wait for it is bounded by twice the heartbeat interval, the whole sweep by the TTL. A close waits at most for one heartbeat (twice the interval);
- holder `worker:<host>:<pid>:<random>`; `CallServer` (NB-013) answers only for a holder with a heartbeat younger than 15 s.

## Calls from other processes

`KernelHost.tick` on a kernel another process holds checks that a live holder exists (else `kernel_unavailable` at once), then submits a `tick` kernel call and waits up to the timeout. The holder claims it, puts it into the same queue (so `kernel_busy` holds across processes), runs it with its own port factory and answers `{"tick": <outcome>}` with the answer's refs. Operation `status` answers the kernel's `KernelStatus` without touching the kernel. Final calls are purged after an hour (`purge_final`).

## Readiness

`/readyz` (`vibesoar_worker.health`) lists `kernels_lease_down` and `kernel_unavailable:<kernel id>` (a held kernel that could not start) from the host's memory, never from a kernel (ND7). They never make the worker unready.

## For NB-021 (the intake on notebooks)

```python
from vibesoar_worker.kernels.runtime import build_host
from vibesoar_worker.kernels import TickPort, TickRequest, Fetched, PortRefusedError

runtime = await build_host(engine, catalog, ports=lambda spec, request: IntakePort(spec, request))
outcome = await runtime.host.tick(
    f"intake:{source}", TickRequest(TickOperation.EVENTS, since=cursor)
)
```

- `catalog`: a `KernelCatalog` over the active PROD intake and requests notebooks (`KernelSpec(notebook_id, version, notebook, parameters)`); the kernel id follows from the metadata.
- `IntakePort.fetch(name, params)` calls `sealer.collect(...)` (NB-012), keeps the `SealedSet`, and returns `Fetched(items=<ITEM_FIELDS dicts>, truncated=...)`; `PortRefusedError("seal_failed")` fails the tick. `advance(to)` raises `PortRefusedError("cursor_ahead")` past `sealed.newest()`.
- **The sealed set comes back the same way wherever the kernel runs:** put what the intake needs (received_at and item ids, hashes, states) into `summary()`; it is `outcome.port`, also through `kernel_calls` (answer at most 1 MiB). The intake delivers that set, never the notebook's own list.
- `outcome.advanced` is the proposed cursor; `outcome.status is TickStatus.DONE` means the notebook ran through. A `not_run` outcome is a failed read for the intake's breaker; the breaker and NFR-12 stay in the intake.
- Spread the polls over the interval (NB-003: aligned ticks p95 21 ms, spread 4 ms).

## For NB-034 (Gold and scheduled ticks)

A Gold kernel (`gold:<capability>`) starts with its lease. `vibesoar_worker.capability_data` (NB-034) ticks it with `TickRequest(TickOperation.SCHEDULE)` and its `GoldPort` after a Silver change (debounced) and on its schedule, and commits a done tick's records; `restart.py` applies unchanged. See `capability_data/README.md`.

## Shadows and drop controls (NB-023)

| Module | What |
| --- | --- |
| `shadow.py` | the kernels of Bronze candidates in TEST: `running_candidates` and `load_candidate` (the `running` read shadow rows of `connector_shadow_runs` on a `<capability>--<stem>` row, the notebook at its commit, both hashes checked), `NotebookShadows` (one `ShadowKernel` per candidate, its own read-only broker, `SealingPort` sealing with step `shadow`), `observe_requests` (the host's observer for the request shadow) |
| `accounting.py` | `UnaccountedScanner` (`knots_bronze_unaccounted_total{source}`, `bronze_unaccounted:<source>`), `StaleSources` and `CountingPort` (`knots_source_stale{source}`, `source_stale:<source>`), `Accounting` and `install` for `/readyz` |

- **Read shadow** of an intake candidate: the intake calls `vibesoar_worker.connectors.shadow.after_tick(source, operation, since, started, delivered)` after every PROD tick; on at most every 4th (K7: the product sees at most 25 % more reads, never two candidate ticks at once) the candidate's own kernel ticks the same window. Its items are sealed with step `shadow`, compared by id (`same`, `changed` with field names, `new`, `missing`), counted on the shadow row and never delivered: no outcome, signal, entity or work item. A candidate error counts as `error` and never reaches the PROD tick.
- **Request shadow** of a requests candidate: the host's observer (`build_host(observe=observe_requests)`) hands every PROD answer with its cited ids to `after_query`; every 4th call the candidate answers the same query in its kernel, the cited ids are compared, the candidate's answer is never returned. The observer runs in the process that holds the PROD kernel, so calls from the API (K4) are shadowed too. More observers can be added with `KernelHost.add_observer` (NB-034b: the Gold runtime's latest PROD events read per intake kernel); each one is called after every tick the host ran and never fails it.
- A candidate kernel is not a host kernel: no lease, no kernel call, no host metric (`knots_shadow_ticks_total{kind,outcome}` instead), started at its first shadow tick, stopped after `VIBESOAR_KERNELS_IDLE_MINUTES`, replaced when its version or file changes, killed after a missed tick, a broken channel or the RSS limit.
- **Unaccounted items**: a sealed `intake` row without an outcome 10 minutes after its seal (never a transport reject, a `testing`, `request` or `shadow` row), counted once per process; scan the sources whose intake kernel this process holds. **Stale sources**: 3 PROD ticks in a row without a successful fetch (an empty one counts as successful); `counting(ports)` wraps the intake's port factory so the counts come back in the outcome's port summary (`accounting`) also through `kernel_calls`.

## On the isolated stack (slot 2)

```sh
cp e2e/stack/isolated.env.example var/isolated-nb-2.env   # then the ports below
# E2E_PORT_POSTGRES=60633 ... (the GAPS ports + 5200), VIBESOAR_DATABASE_URL on 60633
docker build -q -f infra/docker/backend.Dockerfile -t vibesoar-backend:nb-2 .
export E2E_IMAGE_TAG=nb-2
docker compose -p knots-nb-2 -f infra/docker-compose.yml -f e2e/stack/docker-compose.isolated.yml \
  --env-file var/isolated-nb-2.env --profile full up -d migrate db-roles
KNOTS_KERNEL_STACK=knots-nb-2 KNOTS_KERNEL_STACK_ENV=var/isolated-nb-2.env \
  KNOTS_KERNEL_STACK_DB=postgresql://vibesoar_app:local-dev-only@127.0.0.1:60633/vibesoar \
  uv run pytest apps/worker/tests/kernel_host/test_stack.py
docker compose -p knots-nb-2 ... --profile full down -v
```

The test runs two worker containers of the stack (`compose run worker python -m vibesoar_worker.kernels serve`), checks one kernel per source across both, kills the holder and measures the move (`var/nb014-stack.json`).
