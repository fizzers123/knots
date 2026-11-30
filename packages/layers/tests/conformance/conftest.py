"""A throwaway database per test session for the conformance suite and ``vs-layers``
(migrated to head, dropped afterwards), engines as the bootstrap login (setup, checks and
tampering) and as ``app_rw`` in system scope (what the worker uses).

The server comes from VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``).
Without a reachable server the database tests skip, unless VIBESOAR_REQUIRE_DB=1 (CI).
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings

Sessions = async_sessionmaker[AsyncSession]

KEY = b"conformance-test-key-0123456789abcdef"
"""A test key (not a secret of any deployment): at least 32 bytes, as ADR 0006 asks."""


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_conformance_{secrets.token_hex(4)}"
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


@pytest.fixture
async def engine(database_url: str) -> AsyncIterator[AsyncEngine]:
    """The bootstrap login (a superuser in development)."""
    created = async_engine(database_url)
    yield created
    await created.dispose()


@pytest.fixture
async def owner(engine: AsyncEngine) -> Sessions:
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[Sessions]:
    """Sessions as ``app_rw`` in system scope: what the worker uses."""
    created = async_engine(database_url)

    @event.listens_for(created.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield system_sessions(created)
    await created.dispose()


async def tamper(owner: Sessions, statement: str, params: dict[str, object]) -> None:
    """Change a Bronze row or seal behind the triggers, as the bootstrap superuser would."""
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        await session.execute(text(statement), params)
