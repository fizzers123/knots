# CTI read counts (`vibesoar_worker.cti_reads`, AN-050)

ADR 0030 CT9: every read of a TAXII collection writes its counts, `cti.ingested`. Before AN-050 the counts were defined (`vibesoar_connector_sdk.stix.counts`) but nothing wrote them.

## What a read is

A read is one PROD `events` poll of the `taxii-cti` intake: the one read collection of the one `taxii-cti` instance in force (`cti_indicators.silver_parameters` refuses more than one). A canary's tick, a scenario, a TEST run and a shadow's copies are never a read.

## What a read writes, exactly once

| Record | Where | Why |
| --- | --- | --- |
| One `cti.ingested` outbox event, aggregate `cti_collection:<instance>:<collection>` | `record.write` | The read's one audit record (CT9: one per read, never per object). There is no ticket, so no activity entry, as with the indicator sync's audit-only events (`cti_indicators.sync`: `cti.instance_switched_off`, a state change no open ticket links). `cti.ingested` is a system kind (migration 0060): only KNOTS' system writers append it. A failed read is a `failure` in the audit trail. |
| Its collection's row in `cti_reads` (migration 0060) | the same transaction | What the CTI sources page shows (`getCtiInstances`, `lastRun`). It is replaced only by a read that finished later. |
| Prometheus counters | after the commit (`record.observe`) | `knots_cti_reads_total{instance,outcome}`, `knots_cti_read_objects_total{instance,outcome}`, `knots_cti_read_refused_total{instance,reason}`, `knots_cti_reads_unrecorded_total{code}` |

The event's `event_id` (and the row's `read_id`) is a UUIDv5 of the read: the sealed set's hash of the batch as it came, or `poll:<source>:<start>` for a poll no Silver run counts. It is inserted `ON CONFLICT DO NOTHING`, and the row only follows an inserted event. So a read never has two records, and never both a partial and a full one.

## Where each read is written (one place per read)

1. **The Silver commit** of the read's batch (`silver_records.store.commit`), in the same transaction as its records: the full counts, written only if the rows commit.
2. **The batch's final failure** (`silver_records.runtime.SilverRuntime.abandon`), in a transaction of its own: the last attempt's counts so far and a code. Final means one of:
   - no durable queue is configured;
   - the queue is down (the batch is lost);
   - the source has no PROD notebook (`silver_no_notebook`);
   - the durable job's last attempt failed (`silver_records.tasks`, `is_final_attempt`);
   - every seal lost its payload (`silver_unrecoverable`).

   A batch handed to the durable queue writes nothing yet: its job does.
3. **The poll itself** (`capability_data.runtime`'s scheduled `events` tick, `reads.after_events_read`):
   - a read that failed in Bronze: counts 0 and its code, since a failed read seals nothing (`broker.seal`);
   - a read that delivered nothing: only the seal's refusals;
   - a read in a process without a Silver runtime: `silver_not_running`.

The codes of a failed Silver attempt are `silver_failed`, `silver_timed_out`, `silver_write_failed`, `silver_refused` and `silver_canary_check_failed`. A Bronze code that is not a code is `read_failed`.

## What is counted

- **Objects read:** the batch's delivered items, plus the items the seal refused (`oversize`, `too_deep`, `transport_schema`; carried in the batch and the durable job as counts), plus the seals without their payload (`unrecoverable`).
- **Accepted:** the prepared Silver rows.
- **Context:** the items the notebook skipped without a reason.
- **Refused per reason code:**
  - the notebook's codes (`tlp_red_refused`, `schema`, `not_read`, `duplicate`, `unchanged`);
  - the store's `contract`;
  - the seal's codes;
  - `unaccounted`, for an item that a run which ran through neither emitted nor skipped.

A read that ran through accounts for every object. A failed one keeps what it counted before it failed. A reason that is not a code is `other`, and so is every reason after the 31st. The instance and collection are the ones the run's parameters named (AN-038), else the ones in force. Without a `taxii-cti` instance nothing is written (`knots_cti_reads_unrecorded_total{code="instance_not_configured"}`).

Records hold counts and codes only: never an object's content, an indicator value, a credential or a server's text.

## Not covered

- An events tick of `taxii-cti` that another caller makes (none exists today) is counted only when its items reach the Silver runtime.
- The indicator book's outcomes (`IngestCounts.outcomes`) stay empty. The sync is its own job over every row (`cti_indicators`), and each of its state changes already writes its own audit record.

## Tests

- `apps/worker/tests/cti_reads/`: one event and one row per read, written once, a row replaced only by a later read, a failure in the audit trail, the poll's three cases and the case left to Silver, another source, no instance in force, counts from a run.
- `apps/worker/tests/silver_records/test_cti_reads.py` (real sandbox): a committed read, a read failing part-way, a queued read counted by its job once (partial or full), no PROD notebook, another source.
