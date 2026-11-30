"""Helpers of the Bronze tap tests (LY-023): fresh databases, readers, a settable clock.

Bronze rows are append-only even for the tests, and the session database of this package
is shared by every detection test, so every tap test runs on a **fresh database** of its
own (migrated to head, smoke seed, dropped afterwards), as the intake's Bronze tests do
(``tests/signal_intake/bronze_support.py``, copied here: test packages do not import each
other). Detection writes as ``app_rw`` under row level security; the checks read as
``app_rw`` in system scope.
"""

import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import Uuid, bindparam, event, select, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import build_suite
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import BronzeEvent
from vibesoar_db.rls import apply_system_scope
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_layers.settings import BronzeSettings

Sessions = async_sessionmaker[AsyncSession]

ON: Final = BronzeSettings(enabled=True)
OFF: Final = BronzeSettings(enabled=False)
LINEAGE: Final = text(
    "SELECT id, source_id, outcome, step, sealed, held_at FROM bronze_lineage(:ids)"
).bindparams(bindparam("ids", type_=ARRAY(Uuid())))
"""The security-definer function the lineage route reads Bronze through (LY-012)."""


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@contextmanager
def fresh_database() -> Iterator[str]:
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
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        engine = sync_engine(url)
        try:
            with Session(engine) as session, session.begin():
                run_scenario("smoke", session)
        finally:
            engine.dispose()
        yield url
    finally:
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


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
    """One fresh database: ``sessions`` as ``app_rw`` (detection), ``owner`` as the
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
    """``app_rw`` in the system writer's scope (every classification, every row)."""
    await session.execute(text("SET LOCAL ROLE app_rw"))
    await apply_system_scope(session)


async def bronze_rows(owner: Sessions) -> list[BronzeEvent]:
    """Every Bronze row, as ``app_rw`` in system scope."""
    async with owner() as session, session.begin():
        await system_scope(session)
        statement = select(BronzeEvent).order_by(BronzeEvent.received_at, BronzeEvent.id)
        return list(await session.scalars(statement))


async def use_builtin(owner: Sessions) -> None:
    """The step provider ``builtin`` for (detection, detect): KNOTS Simple Detection."""
    async with owner() as session, session.begin():
        await session.execute(
            text(
                "INSERT INTO step_providers (capability, step, provider) "
                "VALUES ('detection', 'detect', 'builtin')"
            )
        )


async def registry_of(suite: MockSuite | None = None) -> tuple[MockSuite, ConnectorRegistry]:
    suite = suite if suite is not None else build_suite()
    registry = ConnectorRegistry()
    await suite.register(registry)
    return suite, registry


@dataclass
class Clock:
    """A settable clock near real time (inside Bronze's partition range)."""

    at: datetime

    def __call__(self) -> datetime:
        return self.at

    def advance(self, **delta: float) -> datetime:
        self.at += timedelta(**delta)
        return self.at


def ids(rows: list[BronzeEvent]) -> set[uuid.UUID]:
    return {r.id for r in rows}
