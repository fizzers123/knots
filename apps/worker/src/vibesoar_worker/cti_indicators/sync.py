"""CTI indicators into the entity graph, and their state changes into activity and audit
(ADR 0030 CT3, CT9, Q8; AN-032).

Every run reads Detection's Silver ``cti_indicators`` of ``taxii-cti`` (every version a
TAXII server served, ``silver-taxii-cti``) and builds one indicator book per instance
(``vibesoar_connector_sdk.stix.IndicatorBook``: aliases, the newest version wins, history
rows, the state). Then, per entity a matchable indicator names (``ip:``, ``domain:``,
``file:``):

- **the graph**: the entity gains ``cti.<instance>`` (the instance's indicators that name
  it, each with its state and ``active``) and the connector among its ``sources``. An
  unknown entity becomes a node (its key as the display name, as detection writes IPs and
  domains); a known one only gains the attribute and the source, as FT-091 does for users.
  Its ``classification`` attribute is at least the strictest of its indicators' (CT4:
  TLP:AMBER is ``confidential``), never lowered, so a lookup capped below it never shows
  the indicator. A node that changed writes one ``entity.upserted`` outbox event, without
  attribute values;
- **the state changes**: the state each indicator had in the attribute KNOTS wrote last
  time, against its state now (``IndicatorBook.changes``): ``revoked``, ``unrevoked``,
  ``expired``, ``renewed``. Each change writes one outbox event per open ticket whose
  activity links one of the indicator's entities (``activity.entity_ref``): the activity
  writer makes it the ticket's system note, the audit writer its audit record. When no
  open ticket links it, one event about the indicator itself (aggregate ``cti_indicator``)
  is the audit record alone: no orphan activity entry. An indicator KNOTS never recorded
  has no change: its first state is not one.

**Only the instance in force is live** (AN-038): the sync of the task names the enabled
``taxii-cti`` instance of the ``connectors`` version in force (its ``instanceId``). Silver
keeps the rows of an instance that is no longer configured (another ``instanceId``, the
instance switched off or removed); its ``cti.<instance>`` attributes keep every indicator
with its state but none active (``inForce: false``), so expired or stale intel of a
switched-off source never matches again. The run that switches an instance off writes one
audit record (``cti.instance_switched_off``, aggregate ``cti_instance``, no activity
entry); a later run that finds it switched off writes nothing. Configured again, its
attributes are written as before.

So a revoked indicator stops matching at the next run of this task (its entities'
attributes say ``active: false``, which the detection rule reads), and an un-revoked one
matches again. Ids, states and counts only: no indicator value reaches a log or an event
payload beyond the entity id a ticket already shows.
"""

from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_connector_sdk.stix import (
    ChangeKind,
    IndicatorBook,
    IndicatorState,
    StateChange,
    attribute_name,
    cti_attribute,
    entity_classification,
)
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import CTI_CONNECTOR
from vibesoar_contracts.enums import Capability, Classification, EntityKind
from vibesoar_contracts.notebooks import DatasetInput
from vibesoar_contracts.silver import CtiIndicatorRecord
from vibesoar_db import models as db

log = structlog.get_logger("vibesoar.cti")

DATASET: Final = "silver.cti_indicators"
CLOSED_STATES: Final = ("resolved", "closed", "rejected")
"""States in which a ticket gets no further system notes about an indicator."""
CHANGE_EVENT: Final = "cti.indicator_state_changed"
UPSERT_EVENT: Final = "entity.upserted"
INDICATOR_AGGREGATE: Final = "cti_indicator"
SWITCHED_OFF_EVENT: Final = "cti.instance_switched_off"
INSTANCE_AGGREGATE: Final = "cti_instance"
IN_FORCE: Final = "inForce"
"""``false`` in a ``cti.<instance>`` attribute whose instance is not in force (AN-038)."""
MAX_TICKETS: Final = 50
"""Tickets one change is noted on at most (the newest first)."""
_PHRASE: Final = {
    ChangeKind.REVOKED: "was revoked by its source",
    ChangeKind.UNREVOKED: "was un-revoked by its source and matches again",
    ChangeKind.EXPIRED: "expired",
    ChangeKind.RENEWED: "was renewed by its source and matches again",
}


@dataclass
class SyncReport:
    instances: int = 0
    indicators: int = 0
    entities_created: int = 0
    entities_updated: int = 0
    changes: dict[str, int] = field(default_factory=dict)
    notes: int = 0
    audit_only: int = 0
    switched_off: int = 0
    """Instances not in force whose attributes this run switched off (AN-038)."""


async def load(session: AsyncSession) -> list[CtiIndicatorRecord]:
    """Every Silver CTI indicator row (system scope)."""
    from vibesoar_layers.datasets import DatasetReader, PageCursor
    from vibesoar_layers.datasets.reader import MAX_PAGE

    reader = DatasetReader(
        Capability.DETECTION, [DatasetInput(dataset=DATASET, source=CTI_CONNECTOR)]
    )
    found: list[CtiIndicatorRecord] = []
    after: PageCursor | None = None
    while True:
        page = await reader.read_as(
            session, DATASET, CtiIndicatorRecord, source=CTI_CONNECTOR, after=after, limit=MAX_PAGE
        )
        found.extend(r.record for r in page.records)
        if page.next is None:
            return found
        after = page.next


def _states(attribute: object) -> dict[str, IndicatorState]:
    """The states KNOTS wrote last time into one ``cti.<instance>`` attribute."""
    found: dict[str, IndicatorState] = {}
    listed = attribute.get("indicators") if isinstance(attribute, dict) else None
    for entry in listed if isinstance(listed, list) else []:
        if not isinstance(entry, dict):
            continue
        stix_id, state = entry.get("stixId"), entry.get("state")
        if isinstance(stix_id, str) and state in tuple(IndicatorState):
            found[stix_id] = IndicatorState(str(state))
    return found


def _classification(value: object) -> Classification | None:
    try:
        return Classification(str(value)) if value is not None else None
    except ValueError:
        return Classification.CID


def _kind(entity_id: str) -> EntityKind:
    return EntityKind(entity_id.partition(":")[0])


def _upsert_event(entity_id: str, *, created: bool) -> db.OutboxEvent:
    return db.OutboxEvent(
        event_type=UPSERT_EVENT,
        aggregate_type="entity",
        aggregate_id=entity_id,
        actor_id=None,
        payload={"source": CTI_CONNECTOR, "created": created, "aliasesAdded": 0},
    )


def switched_off(value: dict[str, JsonValue]) -> dict[str, JsonValue]:
    """The attribute of an instance that is not in force (AN-038): every indicator kept
    with its state and history, none active, so nothing matches it any more."""
    listed = value.get("indicators")
    entries: list[JsonValue] = [
        {**entry, "active": False} if isinstance(entry, dict) else entry
        for entry in (listed if isinstance(listed, list) else [])
    ]
    return {**value, "active": False, IN_FORCE: False, "indicators": entries}


async def _graph(
    session: AsyncSession,
    book: IndicatorBook,
    now: datetime,
    report: SyncReport,
    *,
    live: bool = True,
) -> dict[str, IndicatorState]:
    """Write the attribute of every entity the book names; the states written last time.
    ``live`` false (the instance is not in force): only entities that hold the attribute
    are switched off, none is created."""
    name = attribute_name(book.instance_id)
    recorded: dict[str, IndicatorState] = {}
    for entity_id, indicators in sorted(book.by_entity().items()):
        value = cti_attribute(indicators, now)
        if not live:
            value = switched_off(value)
        row = await session.scalar(
            select(db.Entity).where(db.Entity.id == entity_id).with_for_update()
        )
        if row is None and not live:
            continue
        if row is None:
            session.add(
                db.Entity(
                    id=entity_id,
                    kind=_kind(entity_id),
                    display_name=entity_id.partition(":")[2][:300],
                    attributes={
                        name: value,
                        "classification": entity_classification(indicators).value,
                    },
                    sources=[CTI_CONNECTOR],
                )
            )
            session.add(_upsert_event(entity_id, created=True))
            report.entities_created += 1
            continue
        before = row.attributes.get(name)
        recorded.update(_states(before))
        sources = row.sources if CTI_CONNECTOR in row.sources else [*row.sources, CTI_CONNECTOR]
        current = _classification(row.attributes.get("classification"))
        level = entity_classification(indicators, current).value
        if (
            before == value
            and sources == row.sources
            and row.attributes.get("classification") == level
        ):
            continue
        row.attributes = {**row.attributes, name: value, "classification": level}
        row.sources = sources
        row.updated_at = now
        session.add(_upsert_event(entity_id, created=False))
        report.entities_updated += 1
    return recorded


async def _open_tickets(session: AsyncSession, entity_ids: Iterable[str]) -> list[str]:
    rows = await session.scalars(
        select(db.Ticket.id)
        .join(db.ActivityEntry, db.ActivityEntry.ticket_id == db.Ticket.id)
        .where(
            db.ActivityEntry.entity_ref.in_(list(entity_ids)),
            db.Ticket.state.not_in(CLOSED_STATES),
        )
        .distinct()
        .order_by(db.Ticket.id.desc())
        .limit(MAX_TICKETS)
    )
    return list(rows)


def _change_event(change: StateChange, aggregate_type: str, aggregate_id: str) -> db.OutboxEvent:
    entity = change.entity_ids[0] if change.entity_ids else None
    return db.OutboxEvent(
        event_type=CHANGE_EVENT,
        aggregate_type=aggregate_type,
        aggregate_id=aggregate_id,
        actor_id=None,
        payload={
            "verb": "noted that the CTI indicator",
            "object": f"{change.stix_id} ({change.instance_id}) {_PHRASE[change.kind]}",
            "via": CTI_CONNECTOR,
            "change": change.kind.value,
            "instanceId": change.instance_id,
            "stixId": change.stix_id,
            "version": change.version.isoformat(),
            "before": change.before.value,
            "after": change.after.value,
            "entityRef": entity,
        },
    )


async def _record_changes(
    session: AsyncSession, changes: Sequence[StateChange], report: SyncReport
) -> None:
    for change in changes:
        report.changes[change.kind.value] = report.changes.get(change.kind.value, 0) + 1
        tickets = await _open_tickets(session, change.entity_ids)
        for ticket_id in tickets:
            session.add(_change_event(change, "ticket", ticket_id))
        report.notes += len(tickets)
        if not tickets:
            session.add(_change_event(change, INDICATOR_AGGREGATE, change.stix_id))
            report.audit_only += 1


def _switched_off_event(instance_id: str, entities: int) -> db.OutboxEvent:
    """One audit record per instance switched off (an aggregate of its own, never a ticket:
    no activity entry)."""
    return db.OutboxEvent(
        event_type=SWITCHED_OFF_EVENT,
        aggregate_type=INSTANCE_AGGREGATE,
        aggregate_id=instance_id,
        actor_id=None,
        payload={
            "verb": "stopped matching the CTI indicators of",
            "object": f"{instance_id}: the instance is not in force",
            "via": CTI_CONNECTOR,
            "instanceId": instance_id,
            "entities": entities,
        },
    )


async def apply(
    session: AsyncSession,
    records: Sequence[CtiIndicatorRecord],
    now: datetime,
    *,
    live: Collection[str] | None = None,
) -> SyncReport:
    """One run over ``records`` (system scope, one transaction): the graph, then the
    state changes against what the graph held before.

    ``live``: the instance ids in force (AN-038; the task passes the enabled ``taxii-cti``
    instance's ``instanceId``, none without one). An instance of ``records`` outside it is
    switched off: its attributes stay with every state, none active (``inForce: false``),
    no state change is noted, and the run that switches it off writes one audit record
    (``cti.instance_switched_off``); a run that finds it switched off already writes
    nothing. ``None``: every instance of ``records`` is in force."""
    report = SyncReport()
    for instance_id in sorted({r.instance_id for r in records}):
        book = IndicatorBook.build(instance_id, records)
        report.instances += 1
        report.indicators += len(book)
        if live is not None and instance_id not in live:
            before = report.entities_updated
            await _graph(session, book, now, report, live=False)
            if report.entities_updated > before:
                session.add(_switched_off_event(instance_id, report.entities_updated - before))
                report.switched_off += 1
            continue
        recorded = await _graph(session, book, now, report)
        await _record_changes(session, book.changes(recorded, now), report)
    log.info(
        "cti indicators synced",
        instances=report.instances,
        indicators=report.indicators,
        created=report.entities_created,
        updated=report.entities_updated,
        changes=report.changes,
        notes=report.notes,
        audit_only=report.audit_only,
        switched_off=report.switched_off,
    )
    return report
