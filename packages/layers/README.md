# vibesoar-layers

Bronze, Silver and Gold ([ADR 0019](../../docs/adr/0019-bronze-silver-gold-layers-and-an-optional-lakehouse-backend.md)): the built-in Bronze store in PostgreSQL and the interface of a layer backend. Import name `vibesoar_layers`.

The signal intake writes Bronze since LY-011 (`vibesoar_worker.signals`), which also runs the seal, partition and purge tasks.

The tables, the row level security and the owner's functions are migrations `0021` (LY-001) and `0027` (NB-002: the broker's rows, `bronze_outcomes`). This package only uses them:

- it writes and reads as `app_rw` in system scope;
- it creates partitions with `bronze_ensure_partitions`;
- it purges with `bronze_purge`.

## Modules

| Module | What |
| --- | --- |
| `backend` | The `LayerBackend` protocol and its frozen values: `BackendCapability` (no `FLOW_EXECUTE`, LAYERS L10), `BronzeRow`, `BronzeBatch`, `Window`, `ShipReport`, `Reconciliation`, `PurgeReport`, `BackendHealth` |
| `bronze` | `canonical`, `payload_sha256`, `root_hash`; `BronzeItem` and `BronzeWriter.write`; `SealRow` and the helpers both writers share (`Partitions`, `apply_budget`, `budget_exceeded`, `insert_rows`, `add_counters`); `read_batches` with its integrity checks |
| `sealing` | `BronzeSealWriter`, the broker's `SealSink` (ND3, NB-012); `ItemOutcome` and `record_outcomes`, the outcomes the intake writes later |
| `datasets` | The Silver and Gold record stores (ND10, ND11, NB-013): `RecordWriter` (strict, per notebook version), `DatasetReader` (typed, under the caller's RLS, `input_undeclared`); [`datasets/README.md`](src/vibesoar_layers/datasets/README.md) |
| `calls` | The kernel call queue `kernel_calls` (ND6, NB-013): `CallClient.submit`, `CallServer` (`claim`, `answer`, `fail`, `serve`), `Notifications`, `expire_overdue`, `purge_final`; [`datasets/README.md`](src/vibesoar_layers/datasets/README.md#the-kernel-call-queue) |
| `seals` | `seal_hour`, `hours_to_seal`, `sources_to_seal`, `verify` |
| `retention` | `ensure_partitions`, `partition_days`, `purge`; the legal hold check of every delete path: `held`, `refuse_if_held`, `may_delete_tickets`, `LegalHoldError` (AN-024) |
| `ceilings` | the source ceilings (LAYERS L6) and the excluded source `portal` |
| `export` | `BronzeExportRow`, the export schema of an external backend, and its cap check (LG8) |
| `builtin` | `BuiltinBackend`, the reference backend |
| `settings` | `VIBESOAR_BRONZE_*` |
| `conformance` | The conformance suite of every backend, its harnesses, the signed report and the adapter entry points (LY-022, [`conformance/README.md`](src/vibesoar_layers/conformance/README.md)) |
| `cli` | `vs-layers verify`, `stats`, `conformance` and `decommission` (LY-022) |

## Settings

| Variable | Default | Bounds |
| --- | --- | --- |
| `VIBESOAR_BRONZE_ENABLED` | `true` (`false` only in an emergency; the worker's `/readyz` warns `bronze_disabled`) | |
| `VIBESOAR_BRONZE_RETENTION_DAYS` | 14 | 1 to 90 |
| `VIBESOAR_BRONZE_MAX_BYTES_PER_SOURCE_DAY` | 2 GiB | 1 MiB to 64 GiB |

`load_settings()` refuses a value outside its bounds when the process starts. Its error names the variable, never the value.

Canary (`testing`) items are kept 2 days, which is fixed. Seals are kept 10 years, like the audit trail.

## Writing (for LY-011)

```python
writer = BronzeWriter(load_settings())  # one per process: it remembers the partitions

# inside SignalIntake.ingest, in the transaction that stores the signals and the cursor
report = await writer.write(session, items)  # items: Sequence[BronzeItem]
```

The transaction must be in system scope (`apply_system_scope`) as `app_rw`.

A `BronzeItem` is one committed item:

- the connector event's `id`, `kind`, `occurredAt`, `entityIds` and `payload`;
- `received_at`;
- the outcome (`emitted`, `ignored`, `rejected` with its reason code, `duplicate`);
- the step (`flow` with `flow_id` and `flow_version`, `builtin`, or `builtin:detection`);
- `connector_version` and `request_name` when the connector reports them, otherwise `None`;
- `testing`.

The classification is not passed. It is always the source's ceiling. The item's id is the signal's id, `UUIDv5(source, transport id)`.

`write`:

- **Never raises for an item.** A `portal` item, a payload over 64 KiB, a field longer than its column, a value JSON cannot carry, a day outside the partition range, or a late write into an hour that is already sealed is skipped and counted in `WriteReport.skipped`, by reason (`Skip`).
- **De-duplicates by id**, within the batch and within the item's UTC day. A re-read is never stored twice in one partition.
- **Applies the byte budget** per source and UTC day. Beyond it, the row keeps its metadata and hash without the payload (`payload_dropped: budget`). The first drop of a source and day writes one `bronze.budget_exceeded` event.
- **Adds the stored rows to `bronze_counters`**, per source and hour, in the same transaction.
- **Reports** the rows stored per outcome (`WriteReport.outcomes`), the payload bytes, the budget drops and the skips by reason: counts only.
- **Is cheap on the hot path** (LY-011's budget: +50 ms p95 at 500 items of 3 KiB): one `INSERT ... SELECT FROM unnest(...)` per 1,000 rows, one array per column, the payloads as one text separated by `RS` (canonical JSON escapes every control character); the "already stored today" lookup is driven by the ids through the `id` index; a missing day's partition is created under a transaction advisory lock, so the concurrent batches of one poll never fail on each other.

Database errors propagate to the caller, as for every other statement of the intake's transaction.

The payload is stored as canonical JSON: UTF-8, sorted keys, no insignificant whitespace. Its SHA-256 is `payload_sha256`. A dropped payload keeps its hash and size.

## Sealing (ND3, NB-012; for NB-014 and NB-021)

The broker seals every item it fetched before a notebook sees it (`vibesoar_connector_sdk.broker.seal`, ADR 0021 section 3). `BronzeSealWriter` is its sink:

```python
from vibesoar_connector_sdk.broker import Sealer
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_worker.detection.store import signal_id

sink = BronzeSealWriter(system_sessions(engine), item_id=signal_id, settings=load_settings())
sealer = Sealer(sink, connector_version=version)  # DeclarativeConnector(..., sealer=sealer)
```

`seal(context, candidates)` opens its own transaction and **commits** before it returns one `SealReceipt` per candidate, in order (`write(session, ...)` does the same in the caller's transaction). It:

- **stores ND3's rows** in `bronze_events`: step `intake`, `request` or `shadow`, no outcome, the request name, the connector version, the source's ceiling, `testing` from the context. `received_at` is the database's `now()`, so a later outcome is never dated before it;
- **seals every item, always** (`SealState`): `stored` (payload and hash), `rejected` (a transport reject: hash, size and reason, never the payload), `metadata_only` (hash and size: `VIBESOAR_BRONZE_ENABLED=false`, or an item no row can hold: a transport id over 200 characters, a kind over 64, more than 100 entities, a value JSON cannot carry; such a row takes stand-ins, `sha256:<hash>`), `budget` (the byte budget of the source and UTC day is spent, `payload_dropped: budget`, unchanged), `duplicate`;
- **keys** an item by `item_id(source, transport id)`, the signal's id; an item without a transport id (a query answer's item, a record that did not map) by `sha256:<payload hash>`;
- **de-duplicates by id, payload hash, step and `testing` per UTC day**: an item sealed before on the same day with the same hash is not stored again, and its receipt names that row's `received_at`. A canary's `testing` copy and a real read never stand in for each other (NB-037b). A real read after a testing copy is a real row of its own: it is decided, hour-sealed and kept as Bronze when the copy goes after 2 days. A testing tick after a real read writes its own `testing` row. The same id with another hash is stored again (one microsecond later within one call, so no seal is ever lost);
- **applies the byte budget** with its `bronze.budget_exceeded` event and adds the rows to `bronze_counters`, as `BronzeWriter` does;
- **fails closed** with `SealWriteError` (a code: `excluded_source`, `source_format`, `request_name`, `outside_partitions`, `hour_sealed`, `conflict`, `clock`) or any database error. The transaction rolls back, the broker raises `seal_failed`, and nothing is retried here, so no second attempt ever gets a fresh budget.

`payload_bytes` holds at most 64 KiB (the column's range): an `oversize` reject stores 65,536 there, and its receipt carries the true size.

**Outcomes** (`bronze_outcomes`, insert-only): `record_outcomes(session, [ItemOutcome(received_at, item_id, outcome, step, ...)])` in the intake's batch transaction, one statement. `received_at` and `item_id` are the sealed entry's (`SealedEntry.received_at`, `.item_id`). Only a sealed `intake` item takes an outcome, once; the decider is `flow` (with the flow and its version), `builtin` or `builtin:detection`; a transport reject has its reason in the seal and takes no outcome.

**Latency** (`tests/layers/test_seal_latency.py`, `benchmark` marker): the seal with its commit plus the outcome statement, against no Bronze write at all, must stay within LY-011's budget (50 ms p95 at 500 items of 3 KiB, 200 ms at 2,000).

## Reading and integrity

`read_batches(session, source, window, limit)` returns the first `limit` batches (at most 500), oldest first. A batch is one commit: the same source and `received_at`.

- An id stored twice (a re-read on a later day) is returned once, with its first row.
- Canary rows are left out unless `include_testing=True`.
- Broker seals (ND3, NB-026): only the rows of the Bronze copy are read (`leaves`, see "Broker seals" below). An `intake` seal comes with the outcome the intake recorded for it in `bronze_outcomes` (`with_outcome`), so a reprocess finds what a flow rejected on notebooks as on the legacy path; one still awaiting its outcome comes without. Request and shadow seals, transport rejects and seals never decided are never part of a batch.
- Before anything is returned, every row is re-hashed. Every sealed hour the rows fall in is recomputed and compared with its seal.
- A difference raises `BronzeIntegrityError` (`code = "bronze_integrity"`, with the source, the hour and the `IntegrityCheck`). The read writes nothing. The caller records the failure in its own transaction with `record_integrity_failure` (`bronze.integrity_failed`).

## Seals

`seal_hour(session, source, hour)` seals one whole UTC hour that has ended. It writes:

- one `bronze_seals` row;
- one `bronze.sealed` outbox event, whose `event_id` is the seal's `audit_event_id`.

It is idempotent per source and hour, also under a concurrent seal. The database refuses a seal of an hour that has not ended, and a seal dated other than when it is written (`bronze_seals_check`, migration 0024), for every login: a seal pre-placed for the current or a future hour would make the writer skip that hour's items as `hour_sealed`.

`hours_to_seal(session, start, end)` lists the `(source, hour)` pairs without a seal that hold Bronze: a non-canary row in `bronze_events`, however it was written (a row inserted past the writer has no counter), or a `bronze_counters` row. `sources_to_seal(session, hour)` is the same for one hour. The seal task (`vibesoar_worker.signals.retention.seal_due`) seals them up to the hour before last (`SEAL_LAG`, `last_sealable(now)`).

**The root hash** is the SHA-256 over the lines `<id>:<payload_sha256>\n` of the hour's rows. The rows are ordered by the id (lower-case UUID text) and then the hash. An empty hour hashes the empty string. An external backend computes the same value in SQL for its reconciliation.

**Canary rows are not sealed.** `bronze_purge` deletes them after 2 days, inside days that stay, which would break every seal that held them. They are still re-hashed on every read. LY-011's canary step `bronze_recorded` can therefore check:

- that its item is in Bronze with the expected hash;
- that its hour has a seal after the next seal run.

It cannot check that the item is in the root hash.

`verify(session, start, end, sources=None)` checks every seal in the window and every hour in it that holds non-canary rows, and reports each hour:

- `intact`;
- `failed`, with the check (`payload_hash`, `payload_bytes`, `seal_count`, `seal_root`, `partition_missing`, or `unsealed_hour`: rows and no seal in an hour older than the hour before last, which the seal task should have sealed by now);
- `purged`, when the day is older than the retention and its partition was dropped.

Canary rows are outside every seal, so a canary row added to a sealed hour changes no seal; it is never a raw item either (`getSignalRaw` reads non-canary rows only), and replay leaves canary rows out unless asked.

Each failed hour writes one `bronze.integrity_failed` event (`record=False` writes nothing). `vs-layers verify` calls it.

## Retention

- `ensure_partitions(session)` creates today and 7 days ahead. The writer also asks once per process and day for a missing partition of an item's day.
- `purge(session)` calls `bronze_purge` with the database's `now()` minus `VIBESOAR_BRONZE_RETENTION_DAYS` (or an explicit `before`) and canary rows after 2 days. Before a day's partition is dropped, the rows of linked signals are copied into `bronze_evidence`, where they are kept as long as their work item.
- The purge writes one `bronze.purged` event per source and day: the rows purged, the evidence copies, and the canary rows.
- Only the purge writes `bronze_evidence`: `app_rw` reads it and has no `INSERT` (migration 0024), besides `legal_hold_take` (migration 0053), which copies a new hold's rows at once.
- **Legal holds** (AN-024, ADR 0029 IR7, migration 0053). Before a day is dropped, `bronze_purge` copies every row a hold holds (`bronze_row` objects of a hold that is not released) into `bronze_evidence` with its held ticket, linked or not, canary or not; the canary delete never takes a held row. After the release the purge runs as before. `purge` logs how many rows are held (`held`), never which.
- **The hold check of every other delete path.** `held(session, kind, ids)` answers which ids a hold holds (`legal_hold_active`); `refuse_if_held` raises `LegalHoldError` (code `legal_hold`, `str()` names the kind and a count, never an id); `may_delete_tickets(session, ids)` gives the tickets no hold holds. The seams that must call it: the insider retention sweep (AN-022) before it deletes a case's subject link and evidence copies, and the breach retention (ADR 0028; none yet). The database's delete guards refuse a held row anyway (`legal_hold_guard_<table>`), so a path that forgets fails instead of deleting.
- `bronze_purge` (`DETACH PARTITION`) and `bronze_ensure_partitions` (`CREATE TABLE ... PARTITION OF`) take `ACCESS EXCLUSIVE` on `bronze_events` and give up after 2 seconds (`lock_timeout`, `lock_not_available`, migration 0024), so they never queue the intake behind a long reader such as `vs-layers verify`. The worker's daily tasks log the deferral and do it on their next run; the writer's own partition creation runs in the intake's savepoint and costs one counted Bronze write (`write_failed`), never the batch.

## The built-in backend

`BuiltinBackend(sessions)` implements `LayerBackend` over the local store. Each call opens its own transaction in system scope.

- `ship` and `export_silver` do nothing, because there is no copy.
- `read_batches` reads the local partitions.
- `reconcile` compares the local hour with its seal.
- `purge` drops partitions and makes the evidence copies.
- Its only capability is `bronze_read`.
- It is always active. `layer_backends` refuses `builtin`.

## Export (LG8)

`export_row(row, cap=...)` maps a `BronzeRow` to `BronzeExportRow`, the columns of ADR 0019 section 6.2 and nothing else (`EXPORT_FIELDS`). It refuses with `ExportRefused`:

- `cap_too_high`: a cap above `confidential`;
- `classification_cap`: a row above the cap, so `cid` sources never leave;
- `export_schema`: a row that does not fit the schema, a broker seal without its outcome, and every `request` or `shadow` seal.

The refusals name the code only. `ndjson_line(row)` gives one canonical line of a shipped file.

### Broker seals (ADR 0021 ND3, NB-026)

A row the broker sealed has no outcome of its own; the intake writes it later into `bronze_outcomes`. The lakehouse copy is ADR 0019 section 3.1's Bronze: the intake's committed items, each with its outcome (`outcome` is a required column). `export_state(row, decided, now)` decides per unshipped row, `decided` being its `bronze_outcomes` row as a `DecidedOutcome`:

| State | Rows | What the shipper does |
| --- | --- | --- |
| `ready` | a legacy row (it carries its outcome); an `intake` seal with its outcome | ships it; `with_outcome(row, decided)` puts the outcome, its step, reason and flow version on the row |
| `waiting` | an `intake` seal without an outcome yet | ships the source up to it and no further: never refused, never shipped without its outcome. A backend's file is a contiguous run of the spool, so a row passed over could never follow |
| `never` | `request` seals (ND8: query answers, which ADR 0019 section 3.1 keeps out of Bronze; they are lineage evidence and never get an outcome); `shadow` seals (a TEST candidate's reads, ADR 0018 K7); transport rejects (metadata only); an `intake` seal not decided by `outcome_deadline` (the end of its UTC day plus `OUTCOME_GRACE`, 1 hour) | stays in the built-in store only, like a row above the cap |

The deadline exists because the broker de-duplicates per UTC day: after the item's day a re-read is a new seal and the old one is never decided (a batch held past midnight, or a lost item, which NB-023 counts as unaccounted). An outcome recorded after the deadline does not make the row `ready`, so a row passed over is never shipped later inside a range already shipped.

These names live in `vibesoar_layers.bronze` (the store reads with them) and `vibesoar_layers.export` re-exports them. `leaves(at)` is the same rule in SQL (over `bronze_events` outer-joined with its outcome, `OUTCOME_OF_ITEM`): the shipper's spool selects with it, so a row that never leaves never holds a place in a batch. `exported_hour_digest(session, source, hour, at)` is the count and root hash of what the backend holds of a sealed hour once everything that leaves has shipped; without broker seals it equals the hour's seal.

## Logs

Logs, reports and exceptions carry ids, counts, hashes, source ids and reason codes only (LG13). Rows and items leave `payload`, `entity_ids` and `transport_id` out of their `repr`. The tests put marker values into every payload, entity id and transport id, and fail if a log line or an exception message shows one.

## Tests

`packages/layers/tests/layers/`:

- the database tests run on a throwaway database, migrated to head, as `app_rw` under row level security;
- the tampering tests change rows as the bootstrap superuser, behind the triggers;
- the pure tests cover the values, ceilings, settings and export;
- `test_sealing.py` covers the broker's seals and the outcomes; `test_seal_latency.py` is the seal's benchmark (`make py-bench`).
