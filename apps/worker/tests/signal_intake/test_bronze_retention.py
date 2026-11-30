"""Bronze housekeeping (LY-011): hourly seals, daily partitions, the purge in the daily
signal purge, and the backfill's Bronze history. Fresh databases, as ``app_rw``."""

from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.layers import AUDIT_BRONZE_PURGED, AUDIT_BRONZE_SEALED
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.bronze import hour_of
from vibesoar_layers.retention import partition_days
from vibesoar_layers.seals import verify
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.app import app
from vibesoar_worker.signals import normalisers, retention, tasks
from vibesoar_worker.signals.backfill import backfill

from .bronze_support import (
    ON,
    Clock,
    Database,
    bronze_rows,
    days_from,
    fresh_database,
    make_intake,
    new_id,
    open_database,
    partition_window,
    server_utc_day,
    system_scope,
    xdr_alert,
)
from .test_bronze import add_ticket, reported_mail

XDR = "defender-xdr"


@pytest.fixture
async def database() -> AsyncIterator[Database]:
    normalisers.reset()
    with fresh_database() as url:
        async for opened in open_database(url):
            yield opened


def at_hour(hours_back: int, minute: int = 20) -> datetime:
    return hour_of(datetime.now(UTC)) - timedelta(hours=hours_back) + timedelta(minutes=minute)


async def write(database: Database, received: datetime, source_id: str = XDR) -> str:
    """One item of ``source_id`` committed at ``received``; its transport id."""
    intake = make_intake(database.sessions, {}, Clock(received), ON, correlate=False)
    event_id = new_id("x")
    occurred = received - timedelta(minutes=1)
    payload = reported_mail(occurred) if source_id == "report-phishing" else None
    event = ConnectorEvent(
        id=event_id,
        kind="reported_mail" if payload is not None else "alert",
        occurred_at=occurred,
        payload=payload if payload is not None else xdr_alert(new_id("da"), occurred),
    )
    link = await add_ticket(database) if source_id == "report-phishing" else None
    report = await intake.ingest(
        source_id, [event], received_at=lambda _e: received, link_ticket_id=link
    )
    assert report.stored == 1
    return event_id


async def outbox(database: Database, event_type: str) -> list[db.OutboxEvent]:
    async with database.owner() as session:
        return list(
            await session.scalars(
                select(db.OutboxEvent).where(db.OutboxEvent.event_type == event_type)
            )
        )


async def seals(database: Database) -> dict[tuple[str, datetime], int]:
    async with database.owner() as session:
        rows = await session.execute(
            select(db.BronzeSeal.source_id, db.BronzeSeal.hour, db.BronzeSeal.row_count)
        )
        return {(s, h.astimezone(UTC)): c for s, h, c in rows}


async def test_seals_cover_the_hours_up_to_the_hour_before_last(database: Database) -> None:
    """The last hour and the current one stay open for late commits. A late write into a
    sealed hour is skipped, never stored behind its seal."""
    now = datetime.now(UTC)
    for hours_back in (5, 2, 1, 0):
        await write(database, at_hour(hours_back))

    run = await retention.seal_due(database.sessions, now=now)

    assert run.up_to == hour_of(now) - timedelta(hours=2)
    assert await seals(database) == {
        (XDR, hour_of(at_hour(5))): 1,
        (XDR, hour_of(at_hour(2))): 1,
    }
    assert (run.sealed, run.rows) == (2, 2)
    assert len(await outbox(database, AUDIT_BRONZE_SEALED)) == 2
    again = await retention.seal_due(database.sessions, now=now)
    assert (again.sealed, len(await outbox(database, AUDIT_BRONZE_SEALED))) == (0, 2)
    await write_late(database, at_hour(5))
    assert len(await bronze_rows(database.owner)) == 4
    async with database.sessions() as session, session.begin():
        await apply_system_scope(session)
        report = await verify(session, now - timedelta(days=1), now, record=False)
    assert (report.intact, report.failed) == (2, 0)


async def write_late(database: Database, received: datetime) -> None:
    """The signal is stored; Bronze skips the sealed hour."""
    intake = make_intake(database.sessions, {}, Clock(received), ON, correlate=False)
    occurred = received - timedelta(minutes=1)
    event = ConnectorEvent(
        id=new_id("x"), kind="alert", occurred_at=occurred, payload=xdr_alert("da-l", occurred)
    )
    report = await intake.ingest(XDR, [event], received_at=lambda _e: received)
    assert report.stored == 1


async def test_the_purge_drops_old_days_and_keeps_linked_items_as_evidence(
    database: Database,
) -> None:
    old = at_hour(3 * 24)
    unlinked = await write(database, old)
    linked = await write(database, old, "report-phishing")
    recent = await write(database, at_hour(1))

    report = await retention.purge_bronze(
        database.sessions, settings=BronzeSettings(retention_days=1)
    )

    assert report.purged == 2
    assert report.evidence == 1
    assert [r.transport_id for r in await bronze_rows(database.owner)] == [recent]
    async with database.owner() as session, session.begin():
        await system_scope(session)
        evidence = list(await session.scalars(select(db.BronzeEvidence)))
    assert [(e.transport_id, e.ticket_id) for e in evidence] == [(linked, "SEC-RPT-0001")]
    assert unlinked not in {e.transport_id for e in evidence}
    purged = await outbox(database, AUDIT_BRONZE_PURGED)
    assert {e.payload["sourceId"] for e in purged} == {XDR, "report-phishing"}


async def test_the_daily_purge_task_runs_the_bronze_purge(
    database: Database, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vibesoar_worker.signals import runtime

    old = await write(database, at_hour(20 * 24))
    monkeypatch.setenv("VIBESOAR_BRONZE_RETENTION_DAYS", "14")
    runtime.configure(make_intake(database.sessions, {}, Clock(datetime.now(UTC)), ON))
    try:
        await tasks.purge_signals(0)
    finally:
        runtime.configure(None)
    assert old not in {r.transport_id for r in await bronze_rows(database.owner)}


async def test_partitions_are_kept_seven_days_ahead(database: Database) -> None:
    from vibesoar_worker.signals import runtime

    first_day = await server_utc_day(database.owner)
    runtime.configure(make_intake(database.sessions, {}, Clock(datetime.now(UTC)), ON))
    try:
        await tasks.bronze_partitions(0)
    finally:
        runtime.configure(None)
    run_days = days_from(first_day, await server_utc_day(database.owner))
    async with database.sessions() as session, session.begin():
        days = await partition_days(session)
    assert any(partition_window(day) <= days for day in run_days), sorted(days)


def test_the_bronze_tasks_are_scheduled_with_their_locks() -> None:
    seal = app.tasks[tasks.SEAL_TASK]
    partitions = app.tasks[tasks.PARTITIONS_TASK]
    assert seal is tasks.seal_bronze
    assert partitions is tasks.bronze_partitions
    assert (seal.queue, seal.lock) == (tasks.LAYERS_QUEUE, tasks.SEAL_LOCK)
    assert (partitions.queue, partitions.lock) == (tasks.LAYERS_QUEUE, tasks.PARTITIONS_LOCK)
    periodic = app.periodic_registry.periodic_tasks
    seal_schedule = periodic[(tasks.SEAL_TASK, "layers-seal")]
    partitions_schedule = periodic[(tasks.PARTITIONS_TASK, "layers-partitions")]
    assert seal_schedule.cron == "7 * * * *"
    assert partitions_schedule.cron == "41 0 * * *"
    assert seal_schedule.configure_kwargs.get("queueing_lock") == tasks.SEAL_LOCK
    assert partitions_schedule.configure_kwargs.get("queueing_lock") == tasks.PARTITIONS_LOCK


async def test_the_seal_task_seals_through_the_runtime(database: Database) -> None:
    from vibesoar_worker.signals import runtime

    await write(database, at_hour(3))
    runtime.configure(make_intake(database.sessions, {}, Clock(datetime.now(UTC)), ON))
    try:
        await tasks.seal_bronze(0)
    finally:
        runtime.configure(None)
    assert list(await seals(database)) == [(XDR, hour_of(at_hour(3)))]


async def test_the_backfill_writes_bronze_for_the_retention_only_and_seals_it() -> None:
    """Bronze holds every signal of the window, nothing older."""
    normalisers.reset()
    now = datetime.now(UTC)
    settings = BronzeSettings(retention_days=1)
    with fresh_database() as url:
        async for database in open_database(url):
            first = await backfill(database.sessions, days=3, now=now, bronze=settings)
            assert first.bronze_from == hour_of(now) - timedelta(days=1)
            rows = await bronze_rows(database.owner)
            async with database.owner() as session, session.begin():
                await system_scope(session)
                stored = {s.id: s.received_at for s in await session.scalars(select(db.Signal))}
            assert rows
            assert all(r.received_at >= first.bronze_from for r in rows)
            in_window = {i for i, at in stored.items() if at >= first.bronze_from}
            emitted = {r.id for r in rows if str(r.outcome) == "emitted"}
            assert emitted == in_window
            assert first.seals is not None
            assert first.seals.sealed > 0
            sealed = await seals(database)
            assert max(h for _s, h in sealed) <= hour_of(now) - timedelta(hours=2)

            second = await backfill(database.sessions, days=3, now=now, bronze=settings)
            assert second.stored == 0
            assert len(await bronze_rows(database.owner)) == len(rows)
            assert second.seals is not None
            assert second.seals.sealed == 0


async def test_the_backfill_without_bronze_writes_none() -> None:
    normalisers.reset()
    with fresh_database() as url:
        async for database in open_database(url):
            report = await backfill(database.sessions, days=1, bronze=BronzeSettings(enabled=False))
            assert report.stored > 0
            assert (report.bronze_from, report.seals) == (None, None)
            assert await bronze_rows(database.owner) == []
