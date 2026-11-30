"""A throwaway database per test session (the detection fixtures, copied), a settable
clock and helpers for the signal tests. Signals run as ``app_rw`` under row level
security, like in a deployment. These tests run the built-in normalisers, never a flow."""

import os
import secrets
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import event, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

import vibesoar_worker.flows  # noqa: F401 - phishing triage requests import it; reset below
from vibesoar_connectors_mock.sources import SourceSuite, build_sources
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import Signal, SignalIntakeCounter, Ticket
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_worker.detection.signals import EscalationSettings, SignalCorrelator
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake
from vibesoar_worker.signals.runtime import FLOORS, LABELS

normalisers.reset()

RESET = (
    "DELETE FROM ticket_sla_clocks",
    "DELETE FROM tickets",
    "DELETE FROM edges",
    "DELETE FROM entity_aliases",
    "DELETE FROM entities",
    "DELETE FROM outbox",
    "DELETE FROM decisions",
    "DELETE FROM step_providers",
)
"""Detection data only; the smoke users, group and SLA policy stay."""


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _with_database(url: str, name: str) -> str:
    return make_url(url).set(database=name).render_as_string(hide_password=False)


def _seed(url: str) -> None:
    engine = sync_engine(url)
    try:
        with Session(engine) as session, session.begin():
            run_scenario("smoke", session)
    finally:
        engine.dispose()


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = _with_database(server, name)
    try:
        upgrade(url)
        _seed(url)
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


async def clear_signals(session: AsyncSession) -> None:
    """Signals reference tickets and are under forced RLS: delete them as ``app_rw`` in
    system scope, then go back to the owner."""
    await session.execute(text("SET LOCAL ROLE app_rw"))
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    await session.execute(text("DELETE FROM signals"))
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    await session.execute(text("RESET ROLE"))
    await session.execute(text("DELETE FROM signal_intake_counters"))
    await session.execute(text("DELETE FROM signal_source_cursors"))


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Sessions as the database owner, for setup and checks. Resets detection data first."""
    engine = async_engine(database_url)
    makers = async_sessionmaker(engine, expire_on_commit=False)
    async with makers() as session, session.begin():
        await clear_signals(session)
        for statement in RESET:
            await session.execute(text(statement))
        await session.execute(text("SELECT setval('ticket_number_seq', 50000, false)"))
    yield makers
    await engine.dispose()


@pytest.fixture
async def sessions(
    database_url: str, owner: async_sessionmaker[AsyncSession]
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Sessions as ``app_rw``: what detection uses in the tests."""
    engine = async_engine(database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


Sessions = async_sessionmaker[AsyncSession]

WEDNESDAY = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)
"""A working-day morning without a scheduled FortiAnalyzer outage (checked in a test)."""


@dataclass
class Clock:
    at: datetime = WEDNESDAY

    def __call__(self) -> datetime:
        return self.at

    def advance(self, **delta: float) -> datetime:
        self.at += timedelta(**delta)
        return self.at


@pytest.fixture
def clock() -> Clock:
    return Clock()


async def make_intake(
    sessions: Sessions,
    suite: SourceSuite,
    clock: Callable[[], datetime],
    *,
    sources: list[str] | None = None,
    settings: IntakeSettings | None = None,
    escalation: EscalationSettings | None = None,
) -> SignalIntake:
    wanted = sources if sources is not None else suite.ids()
    return SignalIntake(
        sessions,
        {source_id: suite.get(source_id) for source_id in wanted},
        correlator=SignalCorrelator(sessions, labels=LABELS, now=clock, escalation=escalation),
        settings=settings
        if settings is not None
        else IntakeSettings(breaker_failures=1000, read_timeout_seconds=5),
        floors=FLOORS,
        now=clock,
    )


def quiet_sources(clock: Callable[[], datetime]) -> SourceSuite:
    """Sources that publish only what a test hands them."""
    return build_sources(now=clock, generate=False)


async def system_scope(session: AsyncSession) -> None:
    await session.execute(text("SET LOCAL ROLE app_rw"))
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))


async def stored(owner: Sessions, source_id: str | None = None) -> list[Signal]:
    async with owner() as session, session.begin():
        await system_scope(session)
        stmt = select(Signal).order_by(Signal.received_at, Signal.id)
        if source_id is not None:
            stmt = stmt.where(Signal.source_id == source_id)
        return list(await session.scalars(stmt))


async def counters(owner: Sessions, source_id: str) -> tuple[int, int]:
    """(rejected, duplicates) of a source over all hours."""
    async with owner() as session:
        row = (
            await session.execute(
                select(
                    func.coalesce(func.sum(SignalIntakeCounter.rejected), 0),
                    func.coalesce(func.sum(SignalIntakeCounter.duplicates), 0),
                ).where(SignalIntakeCounter.source_id == source_id)
            )
        ).one()
    return int(row[0]), int(row[1])


async def tickets(owner: Sessions) -> list[Ticket]:
    async with owner() as session:
        return list(await session.scalars(select(Ticket).order_by(Ticket.id)))
