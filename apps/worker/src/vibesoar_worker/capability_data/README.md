# The Gold runtime (`vibesoar_worker.capability_data`, NB-034)

ADR 0021 sections 1 and 5, ND11: each capability with a PROD `gold.ipynb` runs it in **one long-lived kernel**, `gold:<capability>`, on the kernel host of NB-014 (one lease, one process, the host's restart rules). The notebook reads the capability's declared Silver (and Gold) inputs and emits the Gold datasets of its contract (`vibesoar_contracts.capability_data`); the runtime commits them to `gold_records`. The equivalence shadow of this module is the evidence a capability switch to `gold` needs.

Nothing changes today's runtime: no capability has a PROD Gold notebook before wave J4, consumers read Gold only with their capability's switch on `gold` (`capability_switches`, default `legacy`), and the runtime runs only where the process's kernel host is built with it (see "Wiring").

| Module | What |
| --- | --- |
| `settings.py` | `VIBESOAR_GOLD_*`: `DEBOUNCE_MS` (200), `TICK_TIMEOUT_SECONDS` (5), `MAX_INPUT_RECORDS` (50,000), `POLL_SECONDS` (1), `CHUNK_RECORDS` (5,000), `EQUIVALENCE_WAIT_SECONDS` (120) |
| `catalog.py` | `GoldNotebook`, `SilverSchedule`; `ProdNotebooks` (the PROD flow versions of kind `gold` and `silver`, read at their commit, hash checked), `BaselineNotebooks` (the shipped `capabilities/`), `StaticNotebooks`; `CombinedCatalog` (Bronze and Gold kernels in one host catalog) |
| `port.py` | `GoldPort`: a tick's reads (declared inputs, system scope, every readable source, bounded) and emits (strict validation, refusals counted) |
| `store.py` | `commit`: the accepted records of a `done` tick in one transaction, only what changed, with the capability's `gold_commit_marks` row (AN-043) |
| `runtime.py` | `GoldRuntime`: triggers, debounce, schedule, the tick and its commit, failures and retries, status |
| `notify.py` | `SilverChange`, `notify_silver_changed` (`pg_notify('knots_silver_changed', '<dataset>@<source>')`), `SilverListener` |
| `equivalence.py` | `Consumer` and `register` (the J4 hook), `evaluate`, `run_equivalence`, the stored and the candidate Gold views |
| `tasks.py` | the task `vibesoar.notebooks.gold_equivalence` on queue `notebooks` |
| `runtime.py` (NB-041) | scheduled reads: `SwitchGate`, `consumers_of`, `ScheduledReadSettings` (`VIBESOAR_SILVER_SCHEDULE_*`), `scheduled_reads` rows, `knots_scheduled_reads_total{source,outcome}`; covered events reads (NB-034b): `prod_events_read`, `covers`, `knots_scheduled_events_covered_total{source}`; inventory only for its readers (BD-016): `EVENTS_DATASETS`, `consumers_of(..., inventory=True)`, `knots_scheduled_inventory_skipped_total{source}` |
| `firewall.py` | the consumer `firewall-inventory` (NB-042): the firewall gateway's `inventory()` from the firewall and from Gold; registered by `register_firewall_inventory()`, which the task's registration hook calls, never at import |
| `runtime.py` (NB-037) | `GoldRuntime.prod_notebooks()`: the Gold notebooks PROD runs now, from the runtime's source; the Gold canary (`vibesoar_worker.canary.records`) runs that version in a fresh kernel on its canary records only, never through this runtime's commit |
| `metrics.py` | `knots_gold_ticks_total{capability,outcome}`, `knots_gold_records_total{capability,dataset,outcome}`, `knots_gold_records_refused_total{capability,dataset,code}`, `knots_gold_lag_seconds{capability}`, `knots_gold_last_success_timestamp_seconds{capability}` |

`apps/worker/src/vibesoar_worker/kernels/schedule.py` (also NB-034) holds the scheduled ticks: `Scheduler`, `every_seconds` (5 s to 24 h) and `knots_scheduled_ticks_total{kind,outcome}`.

## When a Gold kernel ticks

- **After a Silver change of an input.** A Silver writer calls `notify_silver_changed(session, [SilverChange(dataset, source)])` in the transaction that writes the records; the notification is delivered at commit, never for a rollback. The process holding `gold:<capability>` listens and marks every capability whose declared inputs cover `silver.<dataset>` of that source.
- **Debounced per capability** (`VIBESOAR_GOLD_DEBOUNCE_MS`, 200): at most one tick per window. A change while the capability is idle ticks at once; changes within the window after a tick's start are taken together by one tick at the window's end; a change during a tick ticks once more after it. A burst of Silver commits costs one or two ticks, never one per commit.
- **On its schedule** (`metadata.knots.schedule.everySeconds`, 5 s to 24 h): a lost notification costs at most one interval. The first scheduled tick is spread over the interval by the key's hash (NB-003).
- **Once when the lease comes to this process**, after the listener reconnected (notifications may have been lost: every capability is marked), and when the PROD version changes.

Only the lease holder ticks. A Gold tick that another process sends through `kernel_calls` (an operator's probe) gets a port that validates and counts but never stores: only the runtime commits Gold, after its own ticks.

## A tick

`TickRequest(schedule)` with a `GoldPort`, within `VIBESOAR_GOLD_TICK_TIMEOUT_SECONDS`:

- `knots.read(dataset, source=None)` reads a declared input in system scope through `DatasetReader` (NB-013): only declared inputs the capability may read (its home sources, its contract's Silver inputs, NB2), every record re-hashed and validated. A Silver input declared without a source reads every source the capability may read it from, in one transaction. More than `VIBESOAR_GOLD_MAX_INPUT_RECORDS` records, an integrity failure or a database error refuses the read and **the tick writes nothing**.
- `knots.emit(dataset, record)` is validated strictly against the contract (`RecordWriter.prepare`): accepted, or answered `accepted: false`, **counted** (`knots_gold_records_refused_total`) and **never stored**. The other records of the tick are committed.
- **The commit** runs only for a `done` tick whose reads all passed, and only when the kernel that ran it is still the version the port was made for (a promotion replaced it otherwise: nothing is committed, the next poll ticks again). One transaction; per dataset and key the last record emitted; a record whose SHA-256 equals the stored one is left as it is (`unchanged`: no new version, no new `observedAt`); a changed or new record is written with the newest `observedAt` of the tick's inputs (the database's `now()` when it read nothing). The store's rules apply: the next version, the classification never lowered, a topic never dropped.

## Reading at bank volume: `changes` and `window` (NB-035, ND11a)

Each input of a Gold notebook declares how its tick reads it (`metadata.knots.inputs[].read`, `vibesoar_contracts.notebooks.InputRead`):

| `read` | A tick reads | For |
| --- | --- | --- |
| `all` (default) | every record, up to `VIBESOAR_GOLD_MAX_INPUT_RECORDS` | small inputs |
| `changes` | the Silver records committed since the capability's last committed tick, in commit order, at most `VIBESOAR_GOLD_CHUNK_RECORDS` (5,000) per source | a Gold whose output follows its input item by item (Detection's alerts) |
| `window` + `window: <ISO 8601 duration>` (PT1M to P90D) | every record observed within the window before the tick: a full recompute over it | periodic summaries (UEBA baselines, access reviews) |

**The watermark follows the commit order.** Every Silver row carries `change_seq`, a number its trigger hands out under a transaction-scoped advisory lock (migration 0030): Silver writers take their numbers one transaction at a time, so a visible number means every lower one is visible or rolled back. The runtime keeps one watermark per `changes` input and source (`GoldState.marks`): the highest number its last committed tick read. A tick reads the numbers above it; the port only proposes the new watermark (`GoldPort.proposed`) and the runtime keeps it after the commit, so a failed tick reads the same records again. A Silver commit that lands during a tick has a higher number than anything that tick read and is taken by the next tick, exactly once (`test_volume.py`). Wall clock, `observed_at` and transaction ids are not used: the cluster's snapshot horizon is held back by any long write transaction on the server.

**Bootstrap.** Without a watermark (the runtime started, a new version, a rollback, or the lease came to this process) a `changes` input recomputes once: the records at or below the dataset's watermark of that moment, in key order, 5,000 per source and tick (bounded by the emit budget of 10,000 a tick), each chunk its own tick and commit; then the changes above that watermark. A record written during the bootstrap leaves the key-ordered read and is a change. A Silver commit never starts a bootstrap, and the bootstrap is off the 250 ms path: commits that arrive during it are taken by the first change tick after it (seconds at 50,000 records). A full chunk of changes (a backlog) ticks again at once, after the debounce, the same way.

**Deletions.** Silver records are never deleted (the store has no delete for `app_rw`), so `changes` carries no tombstones, and Gold keeps every record it wrote, as before NB-035: a product's removal reaches Gold only as a field of a record (a state, a closed time) that its Silver notebook emits. Gold records outside a `window` are kept too.

**The commit** never writes an older observation over a newer stored one: a changed record takes the newest `observedAt` of the tick's inputs or its stored one, whichever is later, so the later tick's content always wins (ticks of a capability commit one after another).

**Own Gold.** `knots.gold_records(dataset, keys)` and `knots.gold_record(dataset, key)` read the capability's stored Gold records of a declared output by key (`GoldPort.gold_records`, one statement); what the tick emitted is not among them until it is committed.

**Batched emits.** On a host that announces `emit_records` in its `hello`, a Gold tick sends its records in messages of up to 1,000 records (one round trip for a usual tick), each validated and accepted on its own; `knots.flush()` returns the flags. The host side is NB-014's `kernels/channel.py`; until it announces the call, the SDK sends one message per record as before (`test_host_features.py` skips until then).

**The equivalence run** of a TEST candidate reading `changes` bootstraps in chunks in its fresh kernel, the records kept in memory.

## Failures (NFR-12)

A failed notebook, a missed or cut tick, a crashed kernel, a refused read or a failed commit write nothing. The capability keeps its last Gold state, so only its datasets' freshness degrades (the capability page reads `max(observed_at)` per dataset, NB-017). The host applies NB-014's rules unchanged (two missed ticks, the memory limit or a crash restart the kernel after a backoff; a new version, a rollback, the daily restart replace it). The runtime tries a failed capability again after a backoff (`VIBESOAR_GOLD_POLL_SECONDS` doubling up to 60 s), never in a loop. `GoldRuntime.readiness_warnings()` lists `gold_failing:<capability>` for a held capability whose last tick failed; it never makes the worker unready.

## Scheduled reads (NB-034, NB-041)

A PROD Silver notebook with `metadata.knots.schedule` names a source whose reads have no caller once its consumers read Gold (shipped: `silver-entra-id` every 5 minutes, `silver-active-directory` and `silver-defender-endpoint` every 15 minutes). Every interval, in the process holding `intake:<source>`:

1. **The gate.** Only an **enabled** Silver flow in PROD has a schedule (NB-080): the Silver runtime runs enabled flows only, so a read between a promotion and the enable would seal the source's items and move its cursor past them while no Silver flow receives them (the demo reset promotes every Silver record notebook first and enables them afterwards). The read runs only while it is **open**: a capability whose Gold reads that source's Silver (a Silver input of the source, or without a source when the capability may read it from there; or another capability's Gold that does, transitively: UEBA reads Identity's Gold) is switched to `gold` (the latest row of `capability_switches`), or is opted in with `VIBESOAR_SILVER_SCHEDULE_SHADOW` (comma-separated capabilities, empty by default) for its equivalence run. An opted-in capability also opens the reads of the sources its contract reads (a home source or a Silver input, `opted_in_readers`) while no Gold version of it is in PROD yet: its first candidate's equivalence run, which the promotion gate's `equivalence` check needs, has its scheduled reads. Closed, and when the switches cannot be read, nothing is sent (`knots_scheduled_reads_total{outcome="gated"}`): **while every consumer is `legacy`, a schedule changes nothing on the wire** (the one rule), and the golden wire log stays as it is.
2. **Inventory**, then **events with a cursor.** The intake kernel gets an `inventory` tick (its outcome goes to the Silver sinks, as before; **only for its readers**, see below) and an `events` tick with `since` = the start of the last successful events read less `VIBESOAR_SILVER_SCHEDULE_OVERLAP_SECONDS` (300), or `VIBESOAR_SILVER_SCHEDULE_LOOKBACK_DAYS` (30, UEBA's window) back for the first one. Its delivered seals go as keys to this process's Silver runtime (`SilverRuntime.after_tick(source, "events", ...)`), which reads them back. An event read twice in the overlap is kept once by the Silver store. **An events read another caller already made is not sent again** (NB-034b): see below.
   **A TAXII read keeps the server's cursor** (AN-062, `next_cursor`). The `events` tick of a `taxii`-paged source reports the server's own cursor in its port summary (`sourceCursor`, the newest `X-TAXII-Date-Added-Last` of the read; `null` when no page's header moved it past `since`). That is the stored cursor, not the worker's start, so `added_after` follows the server's clock (a server whose clock runs behind loses nothing), less the same 300 s overlap (an object a server makes visible after its time of adding is still read). The cursor only moves forward; an empty read, a read without the header and a failed read keep it. A header KNOTS cannot read fails the read (`envelope_invalid`). Once, a cursor the worker's clock wrote before AN-062 (`cursor_at` equal to `succeeded_at`) is set back `LOOKBACK_DAYS`: the next read is a first read on the server's clock. More pages since the cursor than the definition's `maxPages` fail every run with `too_many_pages` (the scheduled read, the source's health and the CTI read's record show it each time) and the cursor stays: the broker drops a read that did not finish, so a partial read that moves the cursor needs the broker to keep the pages it read (a follow-up, not built). No other caller reads `taxii-cti`'s events today; a read that covered it (NB-034b, below) would still move the cursor to that read's start, so such a caller needs the server's cursor first. Every other source is read as before.
3. **The attempt** is the source's row of `scheduled_reads` (migration 0033): `status` (`succeeded`, or `failed` with the first tick's code), `started_at`, `succeeded_at` and `cursor_at` (moved only by a successful events read). The Gold consumers read it to degrade a source as today's consumers do when their own read fails (`vibesoar_worker.ueba.collect`, `vibesoar_worker.enrichment.sections._shares`).

**Covered events reads (NB-034b).** A source's events can have a PROD caller of their own. On the demo world Detection's poll reads Defender for Endpoint's alerts every 2 s with a 120 minute window (`VIBESOAR_DETECTION_POLL_SECONDS`, `VIBESOAR_DETECTION_LOOKBACK_MINUTES`), while UEBA's Gold reads their Silver (`silver.endpoint_threats`). Until NB-034b the schedule read the alerts once more every 15 minutes while UEBA was on `gold` (4 extra `GET /alerts` an hour next to the poll's 1,800). Now the Gold runtime watches every tick its host runs (`KernelHost.add_observer`) and keeps the latest **PROD events read** of each intake kernel (`prod_events_read`): an `events` tick that ran through, whose port is the intake's `CountingPort` (every PROD intake tick, local or through `kernel_calls`; never a canary's testing tick), with at least one fetch, not cut (`truncated`), without a proposed cursor, and not this runtime's own scheduled tick. That read **covers** the scheduled one (`covers`) when its window starts at or before the scheduled `since`, it started after the cursor and at most one interval before the scheduled read. Then the `events` tick is not sent, the items already reached Bronze and Silver with that read, the cursor moves to when it started, and `knots_scheduled_events_covered_total{source}` counts it. The inventory tick is sent as before. The first read of a source (30 days back) and a catch-up after a gated period are never covered by a 120 minute window, so they are sent as before. A source without such a caller (Entra ID, Active Directory, FortiGate, Any.Run, Tenable, ServiceNow CMDB on the demo world) is read exactly as before, and a caller that stops no longer covers after one interval. The observer runs only in the process holding the intake lease, where the scheduled read runs too. The proof is `tests/capability_data/test_covered_events.py`, which counts the requests at the broker per caller.

**The inventory only for its readers (BD-016).** The `inventory` tick goes out only while a capability whose Gold reads a Silver dataset of the source that an inventory read may make is on `gold` (or opted in): any Silver input but `EVENTS_DATASETS` (`events`, the generic events every shipped Silver notebook emits on its events branch only, and Defender for Endpoint's `endpoint_alerts` and `endpoint_threats`, made from `alerts`), directly or through another capability's Gold (`consumers_of(source, notebooks, inventory=True)`; an opted-in capability counts for both ticks, as before). Until BD-016 the schedule read the inventory for any open consumer: with Detection alone on `gold` (its Gold reads Defender for Endpoint's `endpoint_alerts` and `events`) it sent `GET /machines` every 15 minutes, 4 requests an hour (one page each on the demo world), which no Gold read; Microsoft's published limit for List machines is 100 calls a minute and 1,500 an hour ([List machines API](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines)). Now that read goes out only with UEBA (`silver.endpoint_machines`) on `gold` or opted in; a skipped inventory tick counts `knots_scheduled_inventory_skipped_total{source}`, and the attempt is recorded by its events read alone. The same rule spares Entra ID's `users` read while Detection (which reads its `events` only) is the one consumer on `gold`; every other source's consumers read an inventory dataset, so their schedules are unchanged. The proof is `tests/capability_data/test_inventory_reads.py`, which counts the requests at the broker per caller.

**What a Gold consumer reads** (`runtime.py`, NB-041): `consumer_sessions()` (the system scope sessions of this process's Gold runtime; `None` under `VIBESOAR_CONNECTOR_SOURCE=content`, so a consumer stays on today's reads without asking the database), `switch_mode(sessions, capability)` (the latest `capability_switches` row; none is `legacy`), and `source_degraded(sessions, source, now)`: a source is degraded when it has no successful scheduled read, its latest one failed, its last success is older than three intervals (`STALE_INTERVALS`), or an item sealed since that success had a `schema` rejection in `silver_outcomes` (`read_degraded` is the rule without the database). The equivalence run of a capability opted in with `VIBESOAR_SILVER_SCHEDULE_SHADOW` compares on fresh Gold; without the opt-in its consumers find the sources degraded and the run fails, so the opt-in is part of preparing a switch.


A read whose state cannot be read is not sent (`failed`, `state_unavailable`); a read that cannot be recorded is logged. A tick still running when the next is due is skipped, never doubled (`kernels.schedule`). Scheduled `events` seals are step `intake` and take no intake outcome (as inventory seals take none); they count as awaiting an outcome on the Bronze page.

## The equivalence shadow

**The hook for J4.** Each Gold issue registers its consumer once, at import:

```python
from vibesoar_worker.capability_data import Consumer, EquivalenceContext, register


async def legacy(context: EquivalenceContext) -> Outputs: ...  # today's way, PROD data
async def gold(context: EquivalenceContext) -> Outputs:  # from context.gold.records("alerts")
    ...


register(Consumer("detection-correlation", Capability.DETECTION, legacy, gold))
```

Both functions return the consumer's outputs by a key of its choice, as JSON objects; `context.sessions` are system scope sessions on PROD data.

A consumer whose module this package's own imports reach (the inventory sync: the kernel host imports the flows, the flows the enrichment, the enrichment the inventory) cannot register at import without a circular import. It exposes a registration function instead, which `tasks.REGISTRATIONS` lists; the task calls `register_consumers()` before it evaluates (NB-043). Add one function per such consumer there.

**A run** (`vibesoar.notebooks.gold_equivalence`; the API queues `runId`, `capability`, `goldVersion`, `requestedBy`, `startedAt`, `justification`, and the task's keyword arguments are exactly these names) computes every registered consumer of the capability both ways and compares output by output: an output on one side only, or with any field of another value, differs. The Gold side is the stored Gold when the run names the PROD version, or, for the version in TEST, the records the candidate emits in one tick of a fresh kernel (no lease) over PROD Silver, validated and kept in memory, never stored. The run passes only when at least one output was compared and none differed; a consumer that raises, no registered consumer, a version neither in PROD nor in TEST, or a candidate that fails make it `failed`. The finished run is one row of `gold_equivalence_runs` (counts and consumer names, and for a failed run that compared nothing its `code`: `version_mismatch`, `no_consumer`, `candidate_failed` or `gold_not_current`; field names of differences are logged, values never are). A job delivered twice writes its row once.

**The stored Gold is the version's (AN-043).** Only the runtime writes stored Gold, after its host has loaded a promoted version, started its kernel and committed a tick. Until AN-043 a run of the PROD version asked for right after a promotion compared the Gold of before: none after a first promotion (every output `(missing)`: the demo resets' failed runs, ticketing v1 194 of 198 differing on knots-test 2026-11-18, followed a minute later by a pass with the same version and the same Silver), or the previous version's after a later one, which could pass as the new version's evidence. Now every commit (`store.commit`, also of a tick that emitted nothing) upserts the capability's row of `gold_commit_marks` (migration 0058) in the same transaction as its records: the Gold version, the notebook's SHA-256 (the kernel spec's; for a caller without one, the version's in `flow_versions`), `committed_at`, and `caught_up_at`, the time of the latest commit of that version and hash that left nothing more to read (`GoldPort.more` false: the bootstrap complete, no full chunk of changes pending). A commit that leaves more keeps the same version's previous `caught_up_at`; one of another version or hash that leaves more clears it. A run of the PROD version compares only once the row names that version, its hash and a `caught_up_at`; until then it waits (polling every `POLL_SECONDS`, at most `EQUIVALENCE_WAIT_SECONDS`), fails with `version_mismatch` if the version leaves PROD meanwhile, and with `gold_not_current` (nothing compared) when the wait runs out. Under steady ingest every change tick that reads less than a full chunk sets `caught_up_at`, so the wait ends within a tick or two (`test_equivalence_after_promotion.py`). The candidate's run is unchanged; a stored Gold of the right version that lags Silver still differs (the retry for filling reads stays the caller's). The database accepts a passing run as a switch's evidence only for another person within 24 hours (`capability_switches_check`).

## Wiring

The kernel host is built by `vibesoar_worker.connectors.notebooks.start_host` (NB-021). The runtime joins it like this (the change belongs to `connectors/notebooks.py`):

```python
gold = GoldRuntime(ProdNotebooks(sessions, repository_reader(repository)), sessions)  # prod
gold = GoldRuntime(BaselineNotebooks(notebooks_dir), sessions)                       # baseline
built = await build_host(
    engine, gold.catalog(runtime), ports=gold.ports(counting(runtime.port)), ...
)
await gold.start(built.host, connect=listen_connect(engine))
...
await gold.aclose()
```

## Latency at bank volume (`tests/capability_data/test_gold_volume_latency.py`, `benchmark`)

Detection's test notebook with `silver.signals` read as `changes`, from the end of a Silver commit until its Gold alert is visible: one source per commit p95 20–23 ms over 5,000 stored records and 25 ms over 50,000 (the same within noise: the test allows at most 1.5 times plus 25 ms); nine sources in one 5 s poll over 50,000 stored p95 169 ms, the debounce window being most of it. Every tick read one record; the tick and its commit took 14–15 ms at both sizes. The bootstrap of 50,000 records, off the path, took 11.6 s with one message per record and 6.9 s with batched emits (`test_host_features.py`'s host side). Three statements were made independent of the table statistics after they grew with the store: the watermark moves for quiet sources, the watermark query is bounded below, the commit's comparison is the upsert's own (ADR 0021, ND11a).

## Latency (`tests/capability_data/test_gold_latency.py`, `benchmark` marker)

From the end of a Silver commit until its Gold alert is visible to a new transaction, Detection's test notebook projecting 500+ Silver signals (all nine home sources read), debounce 200 ms. On the development machine (shared, load about 3.5): **one source at a time** p95 about 145 to 155 ms; **nine sources in one poll** (commits 0 to 1.1 s apart) p95 150 to 265 ms between attempts, the debounce window being the larger part. A tick reads and re-emits every input record, about 0.17 ms per record (100 records 27 ms, 1,000 records 172 ms, 2,000 records 340 ms, 5,000 records 1 s), so the bound holds only while a Gold tick's inputs stay below about 1,000 records.

Logs carry capabilities, versions, dataset names, counts and codes, never a record value.
