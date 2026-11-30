"""A throwaway database per test session (migrated to head, dropped afterwards) for the
Silver and Gold stores and the kernel call queue (NB-013):

- ``system``: sessions as ``app_rw`` in system scope (the worker, the kernel host);
- ``person``: sessions as ``app_rw`` without a scope; a test scopes each transaction with
  :func:`person_scope` (clearance and need-to-know), as the API's row security does;
- ``owner``: the bootstrap login, for checks and tampering.

The server comes from VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``).
Without a reachable server the database tests skip, unless VIBESOAR_REQUIRE_DB=1 (CI).
Records carry marker values (:data:`MARKERS`); the autouse fixture fails a test whose log
lines show one.
"""

import logging
import os
import secrets
from collections.abc import AsyncIterator, Iterator, MutableMapping
from typing import Final

import psycopg
import pytest
import structlog
from psycopg import sql
from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings
from vibesoar_layers.calls import Scope

Sessions = async_sessionmaker[AsyncSession]

MARKERS: Final = ("MARKER-CITY", "marker.person", "MARKER-THREAT", "MARKER-PARAM")
"""Values that must never reach a log line or an exception message (LG13)."""

PERSON_SCOPE_SQL: Final = text(
    "SELECT set_config('vibesoar.max_classification', :clearance, true), "
    "set_config('vibesoar.ticket_grants', '', true), "
    "set_config('vibesoar.system_scope', '', true), "
    "set_config('vibesoar.need_to_know', :topics, true)"
)


def person_scope(clearance: str, topics: str = "") -> Scope:
    """A person's transaction: a clearance and need-to-know topics, never system scope."""

    async def scope(session: AsyncSession) -> None:
        await session.execute(PERSON_SCOPE_SQL, {"clearance": clearance, "topics": topics})

    return scope


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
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
        yield url
    finally:
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _as_app_rw(engine: AsyncEngine) -> None:
    @event.listens_for(engine.sync_engine, "connect")
    def _set_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()


@pytest.fixture
async def engine(database_url: str) -> AsyncIterator[AsyncEngine]:
    """An engine whose connections are ``app_rw``."""
    built = async_engine(database_url)
    _as_app_rw(built)
    yield built
    await built.dispose()


@pytest.fixture
def system(engine: AsyncEngine) -> Sessions:
    """Sessions as ``app_rw`` in system scope: what the worker uses."""
    return system_sessions(engine)


@pytest.fixture
def person(engine: AsyncEngine) -> Sessions:
    """Sessions as ``app_rw`` with no scope of their own: scope with :func:`person_scope`."""
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    """Sessions as the bootstrap login (a superuser in development): checks, tampering."""
    built = async_engine(database_url)
    yield async_sessionmaker(built, expire_on_commit=False)
    await built.dispose()


@pytest.fixture(autouse=True)
def logs(caplog: pytest.LogCaptureFixture) -> Iterator[list[MutableMapping[str, object]]]:
    """Every structlog entry of the test. Fails the test if a log line names a value."""
    caplog.set_level(logging.DEBUG)
    with structlog.testing.capture_logs() as entries:
        yield entries
    lines = [repr(e) for e in entries] + [r.getMessage() for r in caplog.records]
    leaked = [m for m in MARKERS for line in lines if m in line]
    assert not leaked, f"values in logs: {sorted(set(leaked))}"
