"""Helpers of the Bronze tests (LY-011): fresh databases, clocks near real time, readers.

The Bronze tables are append-only even for the tests, and the session database of this
package is shared by every intake test (whose fixed clocks fall into the same hours), so
every Bronze test runs on a **fresh database** of its own (migrated to head, smoke seed,
dropped afterwards; about two seconds). Workers write as ``app_rw`` under row level
security; the checks read as ``app_rw`` in system scope as well.
"""

import json
import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Final

import psycopg
import pytest
from psycopg import sql
from pydantic import JsonValue
from sqlalchemy import event, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import Connector
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.sources import SourceSuite
from vibesoar_connectors_mock.sources.mock import SignalSourceMock
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import BronzeEvent
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_layers.retention import PARTITIONS_AHEAD
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.detection.signals import SignalCorrelator
from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake
from vibesoar_worker.signals.runtime import FLOORS, LABELS

Sessions = async_sessionmaker[AsyncSession]

ON: Final = BronzeSettings(enabled=True)
OFF: Final = BronzeSettings(enabled=False)
MARKERS: Final = ("MARKER-PAYLOAD-7f3a", "marker.person")
"""Values put into payloads that must never reach a log line (NFR-15, LG13)."""


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


SERVER_UTC_DAY: Final = "SELECT (now() AT TIME ZONE 'UTC')::date"
"""The day on the server's clock, as the Bronze partition functions compute it."""


def _server_utc_day_of(conn: psycopg.Connection[tuple[object, ...]]) -> date:
    row = conn.execute(SERVER_UTC_DAY).fetchone()
    assert row is not None
    day = row[0]
    assert isinstance(day, date)
    return day


@dataclass(frozen=True)
class MigratedDatabase:
    """A fresh database and the UTC day, on the server's clock, read just before its
    migration ran.

    A test of what the migration made "today" (the Bronze partitions of that day and seven
    ahead) names its days from ``migrated_on``, never from the clock when its line runs: UTC
    midnight between the migration and that line would otherwise name a day the migration
    never made (AN-097, as AN-091 in ``packages/db/tests/conftest.py``)."""

    url: str
    migrated_on: date


@contextmanager
def migrated_database(*, seed: bool = True) -> Iterator[MigratedDatabase]:
    """A throwaway database on the test server, migrated to head (smoke seed)."""
    server = _server_url()
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(_libpq(server), autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        migrated_on = _server_utc_day_of(admin)
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        if seed:
            engine = sync_engine(url)
            try:
                with Session(engine) as session, session.begin():
                    run_scenario("smoke", session)
            finally:
                engine.dispose()
        yield MigratedDatabase(url, migrated_on)
    finally:
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@contextmanager
def fresh_database(*, seed: bool = True) -> Iterator[str]:
    """A throwaway database on the test server, migrated to head (smoke seed); its URL."""
    with migrated_database(seed=seed) as made:
        yield made.url


def app_rw_engine(url: str) -> AsyncEngine:
    engine = async_engine(url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    return engine


@dataclass
class Database:
    """One fresh database: ``sessions`` as ``app_rw`` (the worker), ``owner`` as the
    bootstrap login (setup, and checks behind row level security)."""

    url: str
    sessions: Sessions
    owner: Sessions


async def open_database(url: str) -> AsyncIterator[Database]:
    worker, owner = app_rw_engine(url), async_engine(url)
    try:
        yield Database(
            url,
            async_sessionmaker(worker, expire_on_commit=False),
            async_sessionmaker(owner, expire_on_commit=False),
        )
    finally:
        await worker.dispose()
        await owner.dispose()


async def system_scope(session: AsyncSession) -> None:
    await session.execute(text("SET LOCAL ROLE app_rw"))
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))


async def bronze_rows(owner: Sessions, source_id: str | None = None) -> list[BronzeEvent]:
    """Every Bronze row (of ``source_id``), as ``app_rw`` in system scope."""
    async with owner() as session, session.begin():
        await system_scope(session)
        statement = select(BronzeEvent).order_by(BronzeEvent.received_at, BronzeEvent.transport_id)
        if source_id is not None:
            statement = statement.where(BronzeEvent.source_id == source_id)
        return list(await session.scalars(statement))


async def server_utc_day(sessions: Sessions) -> date:
    """The UTC day on the server's clock now: the day a Bronze partition run works from."""
    async with sessions() as session:
        day = await session.scalar(text(SERVER_UTC_DAY))
    assert isinstance(day, date)
    return day


def partition_window(first: date) -> frozenset[date]:
    """The days a partition run on ``first`` keeps: that day and ``PARTITIONS_AHEAD`` ahead."""
    return frozenset(first + timedelta(days=d) for d in range(PARTITIONS_AHEAD + 1))


def days_from(first: date, last: date) -> list[date]:
    """Every day from ``first`` to ``last``: the days a run read between them may work from."""
    return [first + timedelta(days=d) for d in range((last - first).days + 1)]


def created_by_a_run_on(day: date, existing: frozenset[date]) -> int:
    """How many partitions a run on ``day`` creates: the days of its window not there yet."""
    return len(partition_window(day) - existing)


@dataclass
class Clock:
    """A settable clock; Bronze tests run near real time (within the partition range)."""

    at: datetime

    def __call__(self) -> datetime:
        return self.at

    def advance(self, **delta: float) -> datetime:
        self.at += timedelta(**delta)
        return self.at


def near_now(minutes_into_hour: int = 20) -> Clock:
    """A clock at ``minutes_into_hour`` of the current UTC hour (or the one before, if
    that is still ahead), so a test's items share one hour."""
    now = datetime.now(UTC).replace(second=0, microsecond=0)
    at = now.replace(minute=minutes_into_hour)
    if at > now:
        at -= timedelta(hours=1)
    return Clock(at)


def xdr_alert(
    alert_id: str, at: datetime, *, severity: str = "high", **extra: JsonValue
) -> dict[str, JsonValue]:
    """A Defender XDR alert in the product's shape, with marker values."""
    payload: dict[str, JsonValue] = {
        "id": alert_id,
        "title": f"Credential stealer activity detected {MARKERS[0]}",
        "severity": severity,
        "category": "CredentialAccess",
        "firstActivityDateTime": at.isoformat(),
        "createdDateTime": at.isoformat(),
        "mitreTechniques": ["T1555.003"],
        "evidence": [
            {
                "@odata.type": "#microsoft.graph.security.deviceEvidence",
                "deviceDnsName": demo.LAPTOP_FQDN,
            },
            {
                "@odata.type": "#microsoft.graph.security.userEvidence",
                "userAccount": {"accountName": "jmeier", "domainName": "PRIVATBANK"},
            },
        ],
    }
    payload.update(extra)
    return payload


def publish(
    source: SignalSourceMock, payload: dict[str, JsonValue], at: datetime, event_id: str
) -> None:
    source.publish("alert", json.loads(json.dumps(payload)), at=at, event_id=event_id)


def make_intake(
    sessions: Sessions,
    connectors: dict[str, Connector],
    clock: Clock,
    bronze: BronzeSettings,
    *,
    correlate: bool = True,
) -> SignalIntake:
    return SignalIntake(
        sessions,
        connectors,
        correlator=SignalCorrelator(sessions, labels=LABELS, now=clock) if correlate else None,
        settings=IntakeSettings(breaker_failures=1000, read_timeout_seconds=5),
        floors=FLOORS,
        now=clock,
        bronze=bronze,
    )


def only(suite: SourceSuite, *source_ids: str) -> dict[str, Connector]:
    return {source_id: suite.get(source_id) for source_id in source_ids}


def ids(rows: Sequence[BronzeEvent]) -> list[str]:
    return sorted(r.transport_id for r in rows)


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}"
