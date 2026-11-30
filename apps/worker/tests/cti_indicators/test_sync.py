"""The CTI indicator sync on a scratch database (AN-032, ADR 0030 CT3 and Q8): the graph
gains ``cti.<instance>`` and the source; a revoked indicator stops matching at once and an
un-revoked one matches again, each change one outbox event, which the activity writer makes
a system note on each open ticket that links the entity and the audit writer an audit
record; without such a ticket the audit record alone. Synthetic rows only."""

from datetime import UTC, datetime, timedelta
from typing import Final

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk.stix import DEFAULT_RULE, detect, hits_of
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import Tlp
from vibesoar_contracts.enums import ActivityKind, Classification
from vibesoar_contracts.silver import CtiIndicatorRecord
from vibesoar_db import models as db
from vibesoar_worker.cti_indicators import sync, tasks

T0: Final = datetime(2026, 10, 28, 6, 0, tzinfo=UTC)
NOW: Final = datetime(2026, 11, 16, 12, 0, tzinfo=UTC)
LINKED: Final = "ip:198.51.100.66"
LONELY: Final = "ip:198.51.100.67"
ATTRIBUTE: Final = "cti.cti-mock"


def row(
    stix_id: str, entity: str, version: datetime = T0, *, revoked: bool = False
) -> CtiIndicatorRecord:
    address = entity.partition(":")[2]
    return CtiIndicatorRecord.model_validate(
        {
            "sourceId": "taxii-cti",
            "instanceId": "cti-mock",
            "collectionId": "ebc76be2-9180-5b2d-810d-269de39a3b17",
            "stixId": stix_id,
            "version": version.isoformat(),
            "pattern": f"[ipv4-addr:value = '{address}']",
            "patternType": "stix",
            "matchable": True,
            "values": [{"kind": "ipv4-addr", "value": address, "entityId": entity}],
            "tlp": "green",
            "classification": "internal",
            "confidence": 85,
            "validFrom": T0.isoformat(),
            "revoked": revoked,
        }
    )


A: Final = "indicator--e33111db-74ad-56fe-b0ad-91fd97dc39d7"
B: Final = "indicator--f33111db-74ad-56fe-b0ad-91fd97dc39d7"


async def link_open_ticket(owner: async_sessionmaker[AsyncSession], entity: str) -> str:
    async with owner() as session, session.begin():
        ticket = await session.scalar(
            select(db.Ticket.id)
            .where(db.Ticket.state.not_in(sync.CLOSED_STATES))
            .order_by(db.Ticket.id)
            .limit(1)
        )
        assert ticket is not None
        session.add(
            db.ActivityEntry(
                ticket_id=ticket,
                kind=ActivityKind.SYSTEM,
                text_md="KNOTS linked the address (synthetic)",
                entity_ref=entity,
            )
        )
    return ticket


async def run(
    system: async_sessionmaker[AsyncSession], records: list[CtiIndicatorRecord], now: datetime
) -> sync.SyncReport:
    async with system() as session, session.begin():
        return await sync.apply(session, records, now)


async def attributes(owner: async_sessionmaker[AsyncSession], entity: str) -> dict[str, object]:
    async with owner() as session:
        found = await session.get(db.Entity, entity)
        assert found is not None
        assert "taxii-cti" in found.sources
        return dict(found.attributes)


async def changes(owner: async_sessionmaker[AsyncSession]) -> list[tuple[str, str, str]]:
    async with owner() as session:
        rows = await session.execute(
            select(
                db.OutboxEvent.aggregate_type, db.OutboxEvent.aggregate_id, db.OutboxEvent.payload
            )
            .where(db.OutboxEvent.event_type == sync.CHANGE_EVENT)
            .order_by(db.OutboxEvent.id)
        )
        return [(a, i, str(p["change"])) for a, i, p in rows]


def matches(attrs: dict[str, object], entity: str) -> bool:
    rule = DEFAULT_RULE.model_copy(update={"enabled": True})
    event: dict[str, JsonValue] = {
        "sourceId": "fortigate",
        "kind": "traffic",
        "entityRefs": [entity],
        "payload": {"dstip": entity.partition(":")[2]},
    }
    found: dict[str, JsonValue] = {k: v for k, v in attrs.items() if isinstance(v, dict)}
    return detect(rule, event, lambda e: hits_of(e, found if e == entity else {})) is not None


async def test_revoked_stops_matching_and_unrevoked_matches_again(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    """A TLP:GREEN indicator keeps the entity internal, and a first state is not a change.
    A revocation stops the match at once; an indicator no ticket links gets the audit
    record alone. A run in which nothing changed writes nothing."""
    ticket = await link_open_ticket(owner, LINKED)
    first = [row(A, LINKED), row(B, LONELY)]
    report = await run(system, first, NOW)
    assert (report.entities_created, report.changes) == (2, {})
    attrs = await attributes(owner, LINKED)
    assert isinstance(attrs[ATTRIBUTE], dict)
    assert attrs[ATTRIBUTE]["active"] is True
    assert attrs["classification"] == "internal"
    assert matches(attrs, LINKED)
    assert await changes(owner) == []

    revoked = [*first, row(A, LINKED, T0 + timedelta(days=1), revoked=True)]
    revoked += [row(B, LONELY, T0 + timedelta(days=1), revoked=True)]
    report = await run(system, revoked, NOW)
    assert report.changes == {"revoked": 2}
    assert (report.notes, report.audit_only) == (1, 1)
    assert not matches(await attributes(owner, LINKED), LINKED)
    assert await changes(owner) == [
        ("ticket", ticket, "revoked"),
        ("cti_indicator", B, "revoked"),
    ]

    unrevoked = [*revoked, row(A, LINKED, T0 + timedelta(days=2))]
    report = await run(system, unrevoked, NOW)
    assert report.changes == {"unrevoked": 1}
    assert matches(await attributes(owner, LINKED), LINKED)
    assert (await changes(owner))[-1] == ("ticket", ticket, "unrevoked")

    nothing_changed = await run(system, unrevoked, NOW)
    assert (nothing_changed.entities_updated, nothing_changed.changes) == (0, {})


async def test_a_change_becomes_one_activity_entry_and_one_audit_record(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    """The outbox event of a change is the ticket's system note (the activity writer) and
    one audit record (the audit writer), as every event (CLAUDE.md, Events)."""
    from vibesoar_api.activity.consumer import process_pending

    ticket = await link_open_ticket(owner, LINKED)
    await run(system, [row(A, LINKED)], NOW)
    await run(system, [row(A, LINKED), row(A, LINKED, T0 + timedelta(hours=1), revoked=True)], NOW)
    async with owner() as session, session.begin():
        await session.execute(
            text("UPDATE outbox SET activity_processed_at = now() WHERE event_type <> :t"),
            {"t": sync.CHANGE_EVENT},
        )
    async with owner() as session, session.begin():
        assert await process_pending(session) == 1
    async with owner() as session:
        notes = list(
            await session.scalars(
                select(db.ActivityEntry.text_md).where(
                    db.ActivityEntry.ticket_id == ticket,
                    db.ActivityEntry.event_ref.is_not(None),
                    db.ActivityEntry.via == "taxii-cti",
                )
            )
        )
    assert len(notes) == 1
    assert A in notes[0]
    assert "revoked by its source" in notes[0]


async def test_the_task_reads_silver_and_applies(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    tasks.configure(system, clock=lambda: NOW)
    try:
        report = await tasks.run()
    finally:
        tasks.configure(None)
    no_silver_rows_in_the_smoke_world = 0
    assert report.instances == no_silver_rows_in_the_smoke_world
    assert tasks.TASK_NAME == "vibesoar.cti.indicators"


async def test_the_entity_is_at_least_as_classified_as_its_indicators(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    """A higher classification set on the entity is never lowered by a later sync."""
    amber = row(A, LINKED).model_copy(
        update={"tlp": Tlp.AMBER, "classification": Classification.CONFIDENTIAL}
    )
    await run(system, [amber], NOW)
    assert (await attributes(owner, LINKED))["classification"] == "confidential"
    async with owner() as session, session.begin():
        found = await session.get(db.Entity, LINKED)
        assert found is not None
        found.attributes = {**found.attributes, "classification": "cid"}
    await run(system, [amber, row(A, LINKED, NOW)], NOW)
    assert (await attributes(owner, LINKED))["classification"] == "cid"


C: Final = "indicator--c33111db-74ad-56fe-b0ad-91fd97dc39d7"
D: Final = "indicator--d33111db-74ad-56fe-b0ad-91fd97dc39d7"


async def drain(owner: async_sessionmaker[AsyncSession]) -> None:
    """The activity consumer and the audit writer, as their processes run them."""
    from vibesoar_api.activity.consumer import process_pending
    from vibesoar_audit.writer import append_all

    async with owner() as session, session.begin():
        while await process_pending(session, limit=1000):
            pass
    async with owner() as session, session.begin():
        await session.run_sync(lambda s: append_all(s))


async def written_for(
    owner: async_sessionmaker[AsyncSession], stix_id: str
) -> list[tuple[str, int, int]]:
    """Per change event of ``stix_id``: its resource, activity entries and audit records."""
    async with owner() as session:
        events = list(
            await session.scalars(
                select(db.OutboxEvent)
                .where(
                    db.OutboxEvent.event_type == sync.CHANGE_EVENT,
                    db.OutboxEvent.payload["stixId"].astext == stix_id,
                )
                .order_by(db.OutboxEvent.id)
            )
        )
        found: list[tuple[str, int, int]] = []
        for event in events:
            entries = await session.scalar(
                select(func.count())
                .select_from(db.ActivityEntry)
                .where(db.ActivityEntry.event_ref == str(event.event_id))
            )
            records = list(
                await session.scalars(
                    select(db.AuditRecord.resource).where(
                        db.AuditRecord.details["eventId"].astext == str(event.event_id)
                    )
                )
            )
            assert all(r == f"{event.aggregate_type}:{event.aggregate_id}" for r in records)
            found.append(
                (f"{event.aggregate_type}:{event.aggregate_id}", entries or 0, len(records))
            )
        return found


async def test_each_change_is_one_audit_record_and_one_activity_entry_per_linked_ticket(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    """Point 1 of the review: the audit writer's record asserted, for both cases. Two open
    tickets link the entity of ``C``: one activity entry and one audit record on each. No
    ticket links the entity of ``D``: the audit record alone, no orphan activity entry.
    The smoke world has one open ticket, so the test opens a second like it."""
    first = await link_open_ticket(owner, LINKED)
    async with owner() as session:
        second = await session.scalar(
            select(db.Ticket.id)
            .where(db.Ticket.state.not_in(sync.CLOSED_STATES), db.Ticket.id != first)
            .order_by(db.Ticket.id)
            .limit(1)
        )
    if second is None:
        second = "SEC-INC-59001"
        async with owner() as session, session.begin():
            model = await session.get(db.Ticket, first)
            assert model is not None
            columns = {c.key: getattr(model, c.key) for c in db.Ticket.__table__.columns}
            session.add(db.Ticket(**{**columns, "id": second}))
    async with owner() as session, session.begin():
        session.add(
            db.ActivityEntry(
                ticket_id=second,
                kind=ActivityKind.SYSTEM,
                text_md="KNOTS linked the address (synthetic)",
                entity_ref=LINKED,
            )
        )
    await run(system, [row(C, LINKED), row(D, LONELY)], NOW)
    revoked = [
        row(C, LINKED),
        row(D, LONELY),
        row(C, LINKED, T0 + timedelta(days=1), revoked=True),
        row(D, LONELY, T0 + timedelta(days=1), revoked=True),
    ]
    await run(system, revoked, NOW)
    await drain(owner)
    assert sorted(await written_for(owner, C)) == sorted(
        [(f"ticket:{first}", 1, 1), (f"ticket:{second}", 1, 1)]
    )
    assert await written_for(owner, D) == [(f"cti_indicator:{D}", 0, 1)]
