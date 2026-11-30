# The Silver runtime (`vibesoar_worker.silver_records`, NB-036)

ADR 0021 section 5, ND10: the Silver **record notebooks** (`capabilities/<capability>/silver-<source>.ipynb` of a source with datasets of its own, `vibesoar_contracts.silver.SOURCE_DATASETS`) read the sealed Bronze items of their source and emit records of `vibesoar_contracts.silver`; this module runs them in PROD, in TEST and in their scenarios, and commits what they emit to `silver_records`. The eight moved normalise flows are not record notebooks: they keep the flow runtime (`FlowNormaliser`), and their sources have no dataset of their own.

**Off by default.** `VIBESOAR_SILVER_RECORDS_ENABLED=false`: nothing reads or writes `silver_records` and today's behaviour is unchanged until NB-060 switches the defaults. No schedule is declared by default either: Silver runs on the sealed items of reads KNOTS already makes, so it adds no egress.

| Module | What |
| --- | --- |
| `settings.py` | `VIBESOAR_SILVER_RECORDS_*`: `ENABLED` (false), `ATTEMPTS` (3), `RETRY_SECONDS` (2, doubling), `QUEUE_BATCHES` (32 per source), `MAX_RECORDS` (50,000 per run), `CATALOG_SECONDS` (10), `SHADOW_MAX_BATCHES` (4) |
| `batch.py` | `SilverBatch`: the sealed items of one read of a source, their keys in `bronze_events`, the read time; `key` is the sealed set's hash |
| `catalog.py` | which notebook runs: `ProdRecords` (the enabled flow's version `in_prod` or `degraded`, read at its commit, hash checked; two for one source run neither, `ambiguous`), `BaselineRecords` (the shipped folder), `StaticRecords` (tests); `is_record_notebook` |
| `runner.py` | one run in the flow sandbox: `knots.read("bronze.<source>")` serves the batch, `knots.emit` is prepared by NB-013's `RecordWriter` (refused records are counted, never stored), `knots.skip` keeps the rejected items; the parameter `observed_at` is the read time |
| `store.py` | the commit: one system-scope transaction with the records, `notify_silver_changed` (NB-034), `silver_outcomes` (migration 0031) and the run's `flow_runs` row |
| `runtime.py` | `SilverRuntime`: the post-tick hook (`after_tick`), NB-034's Silver sink (`scheduled`), the per-source queues, attempts and backoff, the durable queue, the status and `readiness_warnings` |
| `readback.py` | a batch again from its seals (the durable queue, a tick another process ran, a scheduled tick) |
| `tasks.py` | `vibesoar.silver.run_batch` on queue `silver`: a batch by its keys only, queueing lock `silver:<sealed set hash>` |
| `shadow.py` | the shadow of a candidate on the same PROD batch, compared by dataset and key |
| `sealing.py`, `pipeline.py`, `scenarios.py` | the TEST pipeline and the scenarios (no notebook code runs outside the sandbox) |
| `canaries.py` | canary items left out of PROD's batches (NB-037, LR-1) |
| `metrics.py` | `knots_silver_canary_items_total{source,outcome}`, `knots_silver_batches_total{source,outcome}`, `knots_silver_records_total{source,outcome}`, `knots_silver_records_refused_total{source,dataset,code}`, `knots_silver_items_rejected_total{source,reason}`, `knots_silver_items_unrecoverable_total{source}`, `knots_silver_last_success_timestamp_seconds{source}` |
| `wiring.py` | how a process builds it: `connectors.notebooks.start_host` attaches it (hook and sink) when the switch is on; a queue worker builds one for `run_batch` |

## When a record notebook runs

- **After an intake tick.** The notebook connector (`connectors.notebooks.NotebookConnector`) hands the tick's delivered sealed items to `SilverRuntime.after_tick` right after the tick, held in memory; a tick another process ran comes as keys and is read back from its seals. The caller's poll never waits: the batch is queued per source (at most `QUEUE_BATCHES`; one more is dropped and counted) and one task per source runs its batches in order.
- **After a scheduled tick** (NB-034): a Silver notebook with `metadata.knots.schedule` ticks its source's intake (`inventory`); the outcome reaches `SilverRuntime.scheduled`, which reads the sealed items back. None of the shipped notebooks declares a schedule.
- **Never** for a testing tick (a canary, a scenario: `run_marks(testing=True)`), a shadow's copies, a source without a record notebook, or a transport reject (it was never delivered).
- **Never for a canary's item** (NB-037, `canaries.py`): before a batch runs, every event item that names a canary-format entity is looked up in `canary_runs`. An item a canary run registered within 24 hours, naming only that run's declared entities (`vibesoar_policy.testing.classify_signal`, LR-1), is left out (`knots_silver_canary_items_total{outcome="left_out"}`); the canary runs PROD's version on it itself and keeps its records in `canary_records` only (`vibesoar_worker.canary`, "Silver and Gold canaries"). A batch of nothing else runs nothing. A look-alike without a registration stays in the batch, **real**, and is flagged (`outcome="impersonation"`, log `silver.canary_impersonation` with the seal id). A batch without a look-alike reads nothing more; when the registrations cannot be read the batch fails (`canary_check_failed`) and is tried again, never run with a canary item in it.

What a notebook reads (`knots.items.SealedItem`): `id` and `sha256` of the seal, `request`, `data` (the sealed payload, what Bronze keeps: an event's payload, the whole inventory item) and `record` (the declared record mapping's result in full, `ConnectorEvent` with its payload or `InventoryItem`). A live run and a run from the durable queue read the same.

## A run and its commit

A fresh sandboxed kernel per batch (`flows.sandbox`, as the moved flows run): Landlock, seccomp, no network, an empty environment, the limits. The run channel (`flows.channel.RecordPort`) serves `read` (the batch, only `bronze.<source>` as declared; anything else is `input_undeclared`), `page` and `emit_record`; `emit_signal` and the other flow records are refused.

A succeeded run is committed in **one short** system-scope transaction as `app_rw`, opened only after the sandbox run and the preparation of every record (NB-035 orders Silver writes by `silver_records.change_seq` under a transaction-scoped lock, so Silver writers wait for each other; no transaction is open while a notebook runs):

1. the prepared records (`RecordWriter.write`: a new version only for a newer or changed record, the classification never lowered, a topic never dropped);
2. `notify_silver_changed` for the datasets of the source, when a record was inserted or updated: the Gold runtime hears it at commit, never for a rollback;
3. the rejected items into `silver_outcomes` (`ON CONFLICT DO NOTHING`);
4. the run's `flow_runs` row (PROD; counts; refused records by dataset and code in the summary).

A batch run twice writes nothing twice: the records are `kept`, a rejection is inserted once.

**A record the contract refuses** at `knots.emit` never fails the batch (NFR-12): it is answered `accepted: false`, never stored, counted (`knots_silver_records_refused_total{dataset,code}`), and its item is a rejected item with the reason `contract` and the field names (never the values) in `silver_outcomes` and `knots_silver_items_rejected_total{reason="contract"}`; the batch's other records commit and the source's freshness moves on. **An oversize record** (over 64 KiB: a Bronze item near its cap, wrapped) is the same: never sent over the channel, its item rejected with the reason `oversize` and its size (`bytes=<n>`), counted in `silver_outcomes` and `knots_silver_items_rejected_total{reason="oversize"}`. A run may skip up to four times per item it reads (the channel's `skip` budget follows the batch). `knots.testing` does the same in a notebook's test (`FlowResult.refused`, and the item in `FlowResult.rejected`), so a test can assert it and a notebook needs no duplicate of the contract's limits.

**Parameters from the configuration** (AN-038, `parameters.py`). A PROD run, its shadow and a canary's Silver step (`run_records(..., configured=True)`) give the notebook the parameters its source's provider takes from the configuration in force, only those its `parameters` cell declares: `taxii-cti`'s instance (`vibesoar_worker.cti_indicators.silver_parameters`). Every other source has no provider and runs as before. A refusal fails the run before any item (its summary the reason code): nothing is stored, the batch is tried again like any failed run, and only that source's Silver lags. TEST runs (scenarios, the TEST pipeline) use the notebook's defaults.

## Failures (NFR-12)

A failed run, a refused PROD version (`refused:<code>`) or a failed commit writes nothing. The source's Silver keeps its last state and only its freshness lags (`knots_silver_last_success_timestamp_seconds`; the capability page reads `max(observed_at)` per dataset). `readiness_warnings()` lists `silver_failing:<source>`; it never makes the worker unready, and another source is not affected.

The batch is run again `ATTEMPTS` times in the process with a backoff, then handed to the durable queue: `vibesoar.silver.run_batch` holds **only the keys** of the sealed items (no payload leaves Bronze for the jobs table), with the sealed set's hash as its queueing lock, and reads the items back from `bronze_events`. A seal without its payload (Bronze recording off, the byte budget) cannot be read back: it is left out and counted (`knots_silver_items_unrecoverable_total`), never hidden. A batch that still fails is retried by Procrastinate (5 attempts, exponential wait) and then kept as a failed job. If the queue itself is down, the batch is lost and counted (`outcome="lost"`).

## The CTI read counts (AN-050)

A `taxii-cti` batch is one read of a TAXII collection, and the read writes its `cti.ingested` exactly once (`vibesoar_worker.cti_reads`):

- **its commit** writes the full counts in the same transaction (`store.commit`);
- **its final failure** (`SilverRuntime.abandon`) writes the last attempt's counts so far and a `silver_*` code. Final means: no durable queue, the queue down, no PROD notebook, the durable job's last attempt (`tasks.is_final_attempt`), or every seal without its payload;
- **a batch handed to the durable queue** writes nothing until its job ends.

The record's id comes from the batch as it came (before canary items are left out), so a read has one record at most. The run counts every rejected item per reason (`RecordRun.reasons`, also past `MAX_SKIPS`) and keeps the parameters it was given (`RecordRun.parameters`). The batch and the durable job carry the read's seal-refused counts (`SilverBatch.sealed_refused`, `readback.refused_of_summary`; codes and counts only), which are not part of the batch's key.

## The shadow

While an admin's shadow run of the record notebook's flow is `running` (`shadow_runs`, as for every flow; not a recorded one), every committed PROD batch is also given to the candidate (the flow's version in TEST, hash checked) in a background task after PROD's commit, with its own memory limit and a stricter descriptor reserve, only while descriptors are left (`flows.shadow.pressure`). Its records are **prepared, never written**, and compared with PROD's by `<dataset>:<key>` and each rejected item by `rejected:<item id>` (`same`, `changed` with field names, `new`, `missing`): a candidate that drops an item PROD keeps is `missing`. The counts go to the shadow run's row (`flows.shadow.record_batch`: published coarse at completion), which the promotion gate takes as evidence like any flow's.

## TEST pipeline and scenarios

- **TEST pipeline** (`pipeline.py`, `test_run` in `make notebooks-test`, `vibesoar.notebooks.run_test_pipeline`): the source's Bronze intake notebook names the reads; its `events` and `inventory` requests are sent once each to a fresh TEST tenant of the in-process mock world (fixtures first, NB-016's `record_calls`), the pages split by the declared envelope and sealed as the broker does, and the notebook runs in the sandbox on them. It passes when the run succeeded and the store refused none of its records. One `flow_runs` row (TEST, counts only).
- **Scenarios** (`scenarios.py`, `capabilities/<capability>/scenarios/silver-<source>/<id>.yaml`): `silverInputs` (items as the product's page lists them, each with the declared intake request that fetched it), `expect.records` (a dataset, top-level field values and a `count`, 0 to rule out) and `expect.rejected` (a reason code and a `count`). The runner seals the inputs, runs the notebook in the sandbox and checks the records after `RecordWriter.prepare` (the full contract, the record-level rules included). An expected string value must appear in the scenario's own input or be a short token; a run that fails or emits a refused record is an `error`. No database is needed.

```yaml
name: A business service becomes a CMDB service with its criticality and owner
silverInputs:
  - { request: table_cmdb_ci, payloadRef: payloads/finance-file-services.json }
expect:
  records:
    - id: the-service
      dataset: silver.cmdb_services
      fields: { serviceId: AA-1107, criticality: tier1, ownerId: rhuber }
  rejected:
    - { id: nothing-rejected, reason: schema, count: 0 }
```

## Open: `silver.vdi_sessions`

Citrix sessions come today only from the on-demand `citrix.sessions` query, whose answers are sealed with step `request` and no query kind. The Silver runtime runs on intake ticks and scheduled ticks only; request seals stay ND8's lineage evidence and never reach Silver. So `silver.vdi_sessions` has **no PROD producer**: it is open for J4's UEBA Gold, which decides where the sessions come from.

## Tests

`apps/worker/tests/silver_records/` (real sandbox, real seals, a scratch database): one transaction for records, notification and rejections, rolled back together; refused records counted and not stored; a batch run twice; a failing notebook degrading only its source and going to the queue; the read-back with metadata-only seals counted; the scheduled-tick sink; testing ticks and a full queue; the dataset's classification under row level security; the shadow (100 % same, `missing`); the scenarios and the TEST pipeline; and **end to end** the shipped `capabilities/ticketing/` on real kernels: one `fetch_inventory()` of `servicenow-cmdb` gives `silver.cmdb_services` equal to the inventory sync's parser and `silver.inventory` equal to the read (NB-031's projection), and nothing with the switch off.

Logs carry sources, notebook ids, versions, counts, dataset names and codes, never a value.
