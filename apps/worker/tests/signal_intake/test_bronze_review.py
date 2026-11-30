"""Bronze housekeeping after the LY-040 security review, on fresh databases:

- the seal task finds an hour by its rows, so a row written past the writer (plain SQL as
  ``app_rw``, no counter) is sealed too;
- ``bronze_purge`` and ``bronze_ensure_partitions`` give up after 2 seconds when a long
  reader holds ``bronze_events`` (migration 0024), so the intake never waits behind their
  ``ACCESS EXCLUSIVE`` request: the daily tasks try again on their next run, and the
  writer's own partition creation costs one counted Bronze write, never the batch.

The time bounds are generous (15 seconds against a 2 second lock timeout): without the
timeout every one of these waits until the reader ends, which it never does in time.
"""

import asyncio
import hashlib
import uuid
from collections.abc import AsyncIterator, Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, date, datetime, timedelta
from typing import Final

import psycopg
import pytest
from prometheus_client import REGISTRY
from sqlalchemy import select, text
from sqlalchemy.engine import make_url

from vibesoar_db import models as db
from vibesoar_layers.bronze import hour_of
from vibesoar_layers.retention import PARTITIONS_AHEAD, partition_days
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.signals import normalisers, retention

from .bronze_support import (
    Database,
    MigratedDatabase,
    bronze_rows,
    created_by_a_run_on,
    days_from,
    migrated_database,
    open_database,
    partition_window,
    server_utc_day,
)
from .test_bronze_retention import at_hour, seals, write

XDR = "defender-xdr"
BOUND = 15.0
"""Seconds: far above the 2 second lock timeout, far below "until the reader ends"."""


@pytest.fixture
def migrated() -> Iterator[MigratedDatabase]:
    normalisers.reset()
    with migrated_database() as made:
        yield made


@pytest.fixture
async def database(migrated: MigratedDatabase) -> AsyncIterator[Database]:
    async for opened in open_database(migrated.url):
        yield opened


def metric(name: str, **labels: str) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


@contextmanager
def reader(database: Database) -> Iterator[psycopg.Connection[tuple[object, ...]]]:
    """A long reader (``vs-layers verify``, a replay, a shipment): an open transaction
    holding ``ACCESS SHARE`` on ``bronze_events`` and its partitions."""
    url = make_url(database.url).set(drivername="postgresql").render_as_string(hide_password=False)
    connection = psycopg.connect(url)
    try:
        connection.execute("SET ROLE app_rw")
        connection.execute("SELECT set_config('vibesoar.system_scope', 'on', false)")
        connection.execute("SELECT count(*) FROM bronze_events")
        yield connection
    finally:
        connection.rollback()
        connection.close()


async def test_the_seal_task_seals_an_hour_without_counters(database: Database) -> None:
    at = at_hour(4)
    body = '{"plain":true}'
    async with database.sessions() as session, session.begin():
        await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        await session.execute(
            text("SELECT bronze_ensure_partitions(CAST(:d AS date), 1)"), {"d": at.date()}
        )
        await session.execute(
            text(
                "INSERT INTO bronze_events (received_at, id, source_id, transport_id, "
                "event_kind, occurred_at, payload, payload_bytes, payload_sha256, "
                "classification, outcome, step) VALUES (:at, :id, :s, 't', 'alert', :at, :p, "
                ":n, :h, 'confidential', 'emitted', 'builtin')"
            ),
            {
                "at": at,
                "id": uuid.uuid4(),
                "s": XDR,
                "p": body,
                "n": len(body),
                "h": hashlib.sha256(body.encode()).hexdigest(),
            },
        )
    async with database.owner() as session:
        counters = await session.scalar(select(db.BronzeCounter.source_id).limit(1))
    assert counters is None

    run = await retention.seal_due(database.sessions, now=datetime.now(UTC))

    assert await seals(database) == {(XDR, hour_of(at)): 1}
    assert (run.sealed, run.rows) == (1, 1)


async def test_a_purge_waiting_for_a_reader_never_blocks_the_intake(database: Database) -> None:
    """The purge queues its ACCESS EXCLUSIVE behind the reader, then gives up
    (``lock_not_available``) and tries again on its next run."""
    old = await write(database, at_hour(20 * 24))
    with reader(database):
        purge = asyncio.create_task(
            retention.purge_bronze(database.sessions, settings=BronzeSettings(retention_days=14))
        )
        await asyncio.sleep(0.5)
        fresh = await asyncio.wait_for(write(database, at_hour(0)), timeout=BOUND)
        report = await asyncio.wait_for(purge, timeout=BOUND)
    assert report.days == ()
    assert {old, fresh} <= {r.transport_id for r in await bronze_rows(database.owner)}

    again = await retention.purge_bronze(
        database.sessions, settings=BronzeSettings(retention_days=14)
    )
    assert again.purged == 1
    assert old not in {r.transport_id for r in await bronze_rows(database.owner)}


def partition_table(day: date) -> str:
    return f"bronze_events_p{day:%Y%m%d}"


async def drop_partitions(database: Database, days: Iterable[date]) -> None:
    async with database.owner() as session, session.begin():
        for day in days:
            await session.execute(text(f"DROP TABLE {partition_table(day)}"))


async def partitions(database: Database) -> frozenset[date]:
    async with database.sessions() as session, session.begin():
        return await partition_days(session)


async def migrated_days_earlier(database: Database, migrated_on: date, days: int) -> date:
    """Leave the partitions a migration ``days`` before ``migrated_on`` makes (that day and
    seven ahead), so the clock runs ``days`` past the migration day; that day.

    The server's clock cannot be moved, so the migration day moves back instead: what UTC
    midnight between the migration and the test does, every run."""
    if days == 0:
        return migrated_on
    earlier = migrated_on - timedelta(days=days)
    async with database.owner() as session, session.begin():
        await session.execute(
            text("SELECT bronze_ensure_partitions(CAST(:d AS date), CAST(:n AS integer))"),
            {"d": earlier, "n": days},
        )
    last = migrated_on + timedelta(days=PARTITIONS_AHEAD)
    await drop_partitions(database, [last - timedelta(days=back) for back in range(days)])
    return earlier


@pytest.mark.parametrize("days_past_migration", [0, 1])
async def test_the_partition_task_behind_a_reader_tries_again_next_run(
    migrated: MigratedDatabase, database: Database, days_past_migration: int
) -> None:
    """The dropped partition is the migration's last day, named from the day the fixture
    migrated, never from the clock when the line runs (AN-097). The next run makes it again,
    with every other day of the window it runs on: one day on the migration day, two (the
    dropped day and the new day ahead) a day later."""
    migration_day = await migrated_days_earlier(database, migrated.migrated_on, days_past_migration)
    last = migration_day + timedelta(days=PARTITIONS_AHEAD)
    await drop_partitions(database, [last])
    with reader(database):
        created = await asyncio.wait_for(
            retention.ensure_bronze_partitions(database.sessions), timeout=BOUND
        )
    assert created == 0
    existing = await partitions(database)
    assert last not in existing

    first_day = await server_utc_day(database.owner)
    again = await retention.ensure_bronze_partitions(database.sessions)
    run_days = days_from(first_day, await server_utc_day(database.owner))

    assert again in {created_by_a_run_on(day, existing) for day in run_days}
    after = await partitions(database)
    assert last in after
    assert any(partition_window(day) <= after for day in run_days), sorted(after)


MIGRATION_DAY: Final = date(2026, 11, 25)


@pytest.mark.parametrize(("days_past_migration", "created"), [(0, 1), (1, 2), (7, 8)])
def test_a_run_after_the_migration_day_makes_the_dropped_day_and_the_new_days_ahead(
    days_past_migration: int, created: int
) -> None:
    last = MIGRATION_DAY + timedelta(days=PARTITIONS_AHEAD)
    existing = partition_window(MIGRATION_DAY) - {last}
    run_day = MIGRATION_DAY + timedelta(days=days_past_migration)
    assert last in partition_window(run_day)
    assert created_by_a_run_on(run_day, existing) == created


async def test_the_writers_partition_behind_a_reader_fails_only_the_bronze_write(
    database: Database,
) -> None:
    """30 days back there is no partition yet, so the writer creates it inside the batch.
    ``write`` asserts the signal was stored: the batch committed, Bronze never fails it."""
    before = metric("knots_bronze_dropped_total", source=XDR, reason="write_failed")
    with reader(database):
        stored = await asyncio.wait_for(write(database, at_hour(30 * 24)), timeout=BOUND)
    assert stored not in {r.transport_id for r in await bronze_rows(database.owner)}
    assert metric("knots_bronze_dropped_total", source=XDR, reason="write_failed") == before + 1
