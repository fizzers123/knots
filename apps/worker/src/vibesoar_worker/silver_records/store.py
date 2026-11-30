"""The commit of a succeeded Silver run (NB-036): one system-scope transaction as
``app_rw`` with

- the prepared records (``RecordWriter.write``: the next version only for a newer or
  changed record, the classification never lowered);
- ``notify_silver_changed`` for the datasets of the source that changed (NB-034: the Gold
  runtime hears it at commit, never for a rollback), and for ``taxii-cti``'s CTI indicator
  rows the queued sync of their instances (AN-032, ``cti_indicators.trigger``), and for
  its CTI report rows the queued advisory step of their instances (AN-033,
  ``cti_advisories.trigger``);
- the rejected items into ``silver_outcomes`` (insert-only; an item rejected again by the
  same version for the same reason is kept as it is, so a batch from the durable queue
  writes nothing twice);
- the run's ``flow_runs`` row (PROD, counts only);
- for a ``taxii-cti`` read, its ``cti.ingested`` (AN-050, ``cti_reads``): the outbox event
  of its one audit record and its collection's row in ``cti_reads``, written only if the
  rows commit.

A database error rolls all of it back: the run wrote nothing, the source's Silver keeps its
last state, only its freshness lags (NFR-12).
"""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk.stix.counts import IngestCounts
from vibesoar_contracts.flows import RunEnvironment
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.datasets import RecordWriteReport
from vibesoar_worker.capability_data.notify import SilverChange, notify_silver_changed
from vibesoar_worker.flows import store as flow_store
from vibesoar_worker.silver_records.batch import SilverBatch
from vibesoar_worker.silver_records.catalog import RecordNotebook
from vibesoar_worker.silver_records.runner import RecordRun

INSERT_OUTCOMES = text(
    "INSERT INTO silver_outcomes (received_at, item_id, flow_id, flow_version, reason, fields) "
    "SELECT r.received_at, r.item_id, :flow_id, :flow_version, r.reason, "
    "string_to_array(r.fields, chr(31)) "
    "FROM unnest(CAST(:received_at AS timestamptz[]), CAST(:item_id AS uuid[]), "
    "CAST(:reason AS text[]), CAST(:fields AS text[])) "
    "AS r(received_at, item_id, reason, fields) "
    "ON CONFLICT DO NOTHING"
)


@dataclass(frozen=True)
class Committed:
    report: RecordWriteReport
    rejected: int
    changed: frozenset[str]
    """The datasets told to the Gold runtime."""
    ingested: IngestCounts | None = None
    """The read's ``cti.ingested`` this commit wrote (a ``taxii-cti`` read, AN-050)."""


async def commit(
    session: AsyncSession,
    notebook: RecordNotebook,
    batch: SilverBatch,
    run: RecordRun,
    *,
    started_at: datetime,
    ended_at: datetime,
    read_key: str | None = None,
) -> Committed:
    """Write ``run`` of ``notebook`` on ``batch`` in the caller's transaction. ``read_key``:
    the read's id (the sealed set's hash of the batch as it came, before canary items were
    left out), ``batch.key`` without one. A run that changed a dataset starts, at its
    commit, the CTI indicator sync (AN-032) and the CTI advisory reports (AN-033) of the
    instances it wrote."""
    await apply_system_scope(session)
    report = RecordWriteReport()
    if run.writer is not None and run.prepared:
        report = await run.writer.write(session, run.prepared)
    changed = frozenset(run.datasets) if report.inserted or report.updated else frozenset()
    await notify_silver_changed(session, [SilverChange(d, batch.source) for d in changed])
    if changed:
        from vibesoar_worker.cti_advisories.trigger import after_silver as advisories_after
        from vibesoar_worker.cti_indicators.trigger import after_silver

        written = [(p.target.name, p.valid.document) for p in run.prepared]
        await after_silver(session, batch.source, written)
        await advisories_after(session, batch.source, written)
    rows = [(batch.key_of(s.item), s) for s in run.skips]
    found = [(key, skip) for key, skip in rows if key is not None]
    if found:
        await session.execute(
            INSERT_OUTCOMES,
            {
                "flow_id": notebook.flow_id,
                "flow_version": notebook.version,
                "received_at": [k.received_at.isoformat() for k, _ in found],
                "item_id": [str(k.item_id) for k, _ in found],
                "reason": [s.reason for _, s in found],
                "fields": [chr(31).join(s.fields) for _, s in found],
            },
        )
    await flow_store.insert_run(
        session,
        flow_store.RunRecord(
            flow_id=notebook.flow_id,
            version=notebook.version,
            environment=RunEnvironment.PROD,
            started_at=started_at,
            ended_at=max(ended_at, started_at),
            status=run.status,
            input_count=len(batch.items),
            output_count=len(run.prepared),
            rejected_count=len(run.skips) + sum(run.refused.values()),
            error_summary=_summary(run),
        ),
    )
    ingested = await _ingested(session, batch, run, read_key or batch.key, ended_at)
    return Committed(report, len(found), changed, ingested)


async def _ingested(
    session: AsyncSession, batch: SilverBatch, run: RecordRun, read_key: str, ended_at: datetime
) -> IngestCounts | None:
    """A ``taxii-cti`` read's full ``cti.ingested`` (AN-050), in this transaction."""
    from vibesoar_worker.cti_reads import ingest_of_run, write

    counts = ingest_of_run(batch, run, failed=None)
    if counts is None:
        return None
    written = await write(session, counts, read_key=read_key, finished_at=ended_at)
    return counts if written else None


def _summary(run: RecordRun) -> str | None:
    if not run.refused:
        return run.summary
    parts = ", ".join(f"{k} {v}" for k, v in sorted(run.refused.items()))
    return f"refused records: {parts}"[:500]


__all__ = ["Committed", "commit"]
