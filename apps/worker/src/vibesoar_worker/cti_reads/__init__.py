"""The counts of every CTI read: ``cti.ingested`` (ADR 0030 CT9, AN-050).

**A read** is one PROD ``events`` poll of the ``taxii-cti`` intake: one collection (the
instance's one read collection, ``cti_indicators.silver_parameters``) of one instance. A
canary's tick, a scenario, a TEST run and a shadow's copies are never a read.

**What a read writes**, exactly once (:mod:`.record`):

- one ``cti.ingested`` outbox event, aggregate ``cti_collection``: the read's one audit
  record. It names no ticket, so the activity writer makes no entry of it, as the indicator
  sync's audit-only events (``cti_indicators.sync``: ``cti.instance_switched_off``, a state
  change no open ticket links) and CT9 (one audit record per read, never per object);
- in the same transaction, the row of its collection in ``cti_reads`` (migration 0060), which
  the CTI sources page reads (``getCtiInstances``), replaced only by a later read;
- after the commit, Prometheus counters (:mod:`.metrics`).

The event's id is a UUIDv5 of the read (:func:`.record.read_id`: the sealed set's hash, or
the source and start of a poll that delivered nothing) and is inserted ``ON CONFLICT DO
NOTHING``: a read never has two records, so never a partial and a full one.

**Where it is written** (one place per read, :mod:`.reads`):

- **the Silver commit** of the read's batch (``silver_records.store.commit``), in the same
  transaction as its records: the full counts, written only if the rows committed;
- **the batch's final failure** (``silver_records.runtime``): the last attempt's counts so
  far and ``failed``, its code, once no attempt is left (no durable queue, the queue down,
  or the durable job's last attempt; ``silver_records.tasks``). A batch handed to the
  durable queue writes nothing yet: its job does;
- **the poll itself** (``capability_data.runtime``'s ``events`` tick), when the read
  failed in Bronze (a failed read seals nothing, ``broker.seal``: counts 0 and its code),
  delivered nothing (only the seal's refusals), or this process runs no Silver runtime.

**Counts only:** the instance and collection ids, objects read, accepted (a Silver row),
used as context, refused per reason code (the notebook's codes, the seal's reject codes,
``unrecoverable`` for a seal without its payload, ``unaccounted`` for an item a run that
ran through neither emitted nor skipped), and a failure code. Never an object's content, an
indicator value, a credential or a server's text: a reason that is not a code is ``other``.
"""

from vibesoar_worker.cti_reads.reads import (
    after_events_read,
    ingest_of_run,
    ingest_without_run,
    write_failed_batch,
)
from vibesoar_worker.cti_reads.record import AGGREGATE, EVENT, observe, read_id, write

__all__ = [
    "AGGREGATE",
    "EVENT",
    "after_events_read",
    "ingest_of_run",
    "ingest_without_run",
    "observe",
    "read_id",
    "write",
    "write_failed_batch",
]
