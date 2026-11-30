"""One read's ``cti.ingested``: the outbox event (its audit record) and the row of its
collection in ``cti_reads``, in the caller's transaction (AN-050).

:func:`write` appends the event with its id from :func:`read_id` (``ON CONFLICT DO
NOTHING``) and only when that inserted it, upserts the collection's row; a row is replaced
only by a read that finished at the same time or later. :func:`observe` counts a written
read in Prometheus, after its transaction committed. Ids, counts and codes only.
"""

from datetime import datetime
from typing import Final
from uuid import UUID, uuid5

import structlog
from pydantic import JsonValue
from sqlalchemy import func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk.stix.counts import EVENT, IngestCounts
from vibesoar_contracts.cti import CTI_CONNECTOR, CtiRunCounts
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.cti_reads import metrics

log = structlog.get_logger(__name__)

AGGREGATE: Final = "cti_collection"
"""The outbox aggregate of a read: a collection of an instance, never a ticket, so the
activity writer makes no entry of it (CT9)."""
NAMESPACE: Final = UUID("6a1b0e57-0c5d-5d0e-9f1c-a0c3e5d1b050")
"""The UUIDv5 namespace of the read ids (fixed: a read's id never changes)."""
FAILURE_OUTCOME: Final = "failure"
"""The audit outcome of a read that failed part-way (``vibesoar_audit.writer``'s meta)."""


def read_id(read_key: str) -> UUID:
    """The id of a read's one record: the event's ``event_id`` and the row's ``read_id``."""
    return uuid5(NAMESPACE, f"{EVENT}:{read_key}")


def aggregate_id(counts: IngestCounts) -> str:
    return f"{counts.instance_id}:{counts.collection_id}"


def payload(counts: IngestCounts, finished_at: datetime) -> dict[str, JsonValue]:
    """The event's payload: ids, counts, codes and the time, never a value."""
    refused: dict[str, JsonValue] = dict(counts.refused)
    found: dict[str, JsonValue] = {
        "verb": "read",
        "object": f"{counts.collection_id} of {counts.instance_id}: {counts.read} objects",
        "via": CTI_CONNECTOR,
        "instanceId": counts.instance_id,
        "collectionId": counts.collection_id,
        "finishedAt": finished_at.isoformat(),
        "read": counts.read,
        "accepted": counts.accepted,
        "context": counts.context,
        "refused": refused,
        "failed": counts.failed,
    }
    if counts.failed is not None:
        found["audit"] = {"outcome": FAILURE_OUTCOME}
    return found


def run_counts(counts: IngestCounts, finished_at: datetime) -> CtiRunCounts:
    """The page's view of a read (``CtiCollection.lastRun``)."""
    return CtiRunCounts(
        finished_at=finished_at,
        read=counts.read,
        accepted=counts.accepted,
        context=counts.context,
        refused=dict(counts.refused),
        failed=counts.failed,
    )


async def write(
    session: AsyncSession, counts: IngestCounts, *, read_key: str, finished_at: datetime
) -> bool:
    """The read's record in the caller's transaction (system scope); ``False`` when the
    read already has one (nothing is written then).

    The insert answers through RETURNING, not ``rowcount`` (the driver answers -1 here):
    the event is read back in system scope, the only scope that sees an event without a
    ticket."""
    await apply_system_scope(session)
    event_id = read_id(read_key)
    connection = await session.connection()
    appended = await connection.execute(
        insert(db.OutboxEvent)
        .values(
            event_id=event_id,
            event_type=EVENT,
            aggregate_type=AGGREGATE,
            aggregate_id=aggregate_id(counts),
            actor_id=None,
            payload=payload(counts, finished_at),
        )
        .on_conflict_do_nothing(index_elements=[db.OutboxEvent.event_id])
        .returning(db.OutboxEvent.id)
    )
    if appended.scalar_one_or_none() is None:
        log.info("cti.read_already_recorded", instance=counts.instance_id)
        return False
    row = insert(db.CtiRead).values(
        instance_id=counts.instance_id,
        collection_id=counts.collection_id,
        read_id=event_id,
        finished_at=finished_at,
        read=counts.read,
        accepted=counts.accepted,
        context=counts.context,
        refused=dict(counts.refused),
        failed=counts.failed,
    )
    table = db.CtiRead.__table__
    await connection.execute(
        row.on_conflict_do_update(
            index_elements=[table.c.instance_id, table.c.collection_id],
            set_={
                "read_id": row.excluded.read_id,
                "finished_at": row.excluded.finished_at,
                "read": row.excluded.read,
                "accepted": row.excluded.accepted,
                "context": row.excluded.context,
                "refused": row.excluded.refused,
                "failed": row.excluded.failed,
                "updated_at": func.now(),
            },
            where=table.c.finished_at <= row.excluded.finished_at,
        )
    )
    return True


def observe(counts: IngestCounts) -> None:
    """A written read in Prometheus (after its commit)."""
    instance = counts.instance_id
    metrics.READS.labels(instance, "succeeded" if counts.failed is None else "failed").inc()
    for outcome, count in (
        ("read", counts.read),
        ("accepted", counts.accepted),
        ("context", counts.context),
        ("refused", sum(counts.refused.values())),
    ):
        if count:
            metrics.OBJECTS.labels(instance, outcome).inc(count)
    for reason, count in counts.refused.items():
        metrics.REFUSED.labels(instance, reason).inc(count)
    log.info(
        "cti.read_recorded",
        instance=instance,
        read=counts.read,
        accepted=counts.accepted,
        context=counts.context,
        refused=sum(counts.refused.values()),
        failed=counts.failed,
    )


__all__ = [
    "AGGREGATE",
    "EVENT",
    "NAMESPACE",
    "aggregate_id",
    "observe",
    "payload",
    "read_id",
    "run_counts",
    "write",
]
