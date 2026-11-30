"""A batch again from its seals (NB-036): the durable queue and the scheduled ticks keep
only the keys of the sealed items; their values are read back from ``bronze_events``
(system scope). A seal without its payload (Bronze off, the byte budget, a transport
reject) or that does not parse is left out and counted (``unrecoverable``), never hidden.
"""

from collections import Counter
from collections.abc import Sequence
from datetime import datetime
from uuid import UUID

from sqlalchemy import select

from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.silver_records.batch import (
    JsonObject,
    Operation,
    SealedKey,
    SilverBatch,
    event_of,
    inventory_of,
    wire_item,
)
from vibesoar_worker.silver_records.catalog import Sessions


async def load_batch(
    sessions: Sessions,
    source: str,
    operation: Operation,
    observed_at: datetime,
    keys: Sequence[SealedKey],
    *,
    sealed_refused: tuple[tuple[str, int], ...] = (),
) -> SilverBatch:
    """The batch of ``keys`` (in their order), read back from their seals, with the read's
    seal-refused counts (``sealed_refused``, AN-050) as they came."""
    rows: dict[tuple[datetime, UUID], db.BronzeEvent] = {}
    if keys:
        async with sessions() as session, session.begin():
            await apply_system_scope(session)
            found = await session.execute(
                select(db.BronzeEvent).where(
                    db.BronzeEvent.source_id == source,
                    db.BronzeEvent.received_at.in_(sorted({k.received_at for k in keys})),
                    db.BronzeEvent.id.in_(sorted({k.item_id for k in keys})),
                )
            )
            rows = {(r.received_at, r.id): r for r in found.scalars()}
            session.expunge_all()
    items: list[JsonObject] = []
    kept: list[SealedKey] = []
    lost = 0
    for key in keys:
        row = rows.get((key.received_at, key.item_id))
        if row is None or row.payload is None or row.request_name is None:
            lost += 1
            continue
        if operation == "events":
            event = event_of(
                row.payload, row.transport_id, row.event_kind, row.occurred_at, row.entity_ids
            )
            if event is None:
                lost += 1
                continue
            payload, value = event
            items.append(wire_item(row.id, row.payload_sha256, row.request_name, payload, value))
        else:
            item = inventory_of(row.payload)
            if item is None:
                lost += 1
                continue
            payload, inventory = item
            items.append(
                wire_item(row.id, row.payload_sha256, row.request_name, payload, inventory)
            )
        kept.append(key)
    return SilverBatch(
        source,
        operation,
        observed_at,
        tuple(items),
        tuple(kept),
        lost,
        sealed_refused=sealed_refused,
    )


def keys_of_summary(summary: JsonObject) -> list[SealedKey]:
    """The delivered items of a tick's port summary (``SealingPort.summary``): the rows
    ``[request, receivedAt, id, state, reject, occurredAt, delivered, kind]``."""
    found: list[SealedKey] = []
    rows = summary.get("entries")
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, list) or len(row) < 7 or row[6] is not True:
            continue
        received, item = row[1], row[2]
        if not isinstance(received, str) or not isinstance(item, str):
            continue
        try:
            found.append(SealedKey(datetime.fromisoformat(received), UUID(item)))
        except ValueError:
            continue
    return found


def refused_of_summary(summary: JsonObject) -> tuple[tuple[str, int], ...]:
    """The items of a tick's port summary the seal refused (``delivered`` false), counted
    per reject code (``oversize``, ``too_deep``, ``transport_schema``; ``not_delivered``
    without one), sorted. Codes and counts only (AN-050)."""
    found: Counter[str] = Counter()
    rows = summary.get("entries")
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, list) or len(row) < 7 or row[6] is not False:
            continue
        reject = row[4]
        found[reject if isinstance(reject, str) and reject else "not_delivered"] += 1
    return tuple(sorted(found.items()))


__all__ = ["keys_of_summary", "load_batch", "refused_of_summary"]
