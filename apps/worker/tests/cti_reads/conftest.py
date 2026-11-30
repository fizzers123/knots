"""AN-050: a throwaway database per test session, migrated to head, for the CTI read
records (as ``apps/worker/tests/cti_indicators``).

The server comes from VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``).
Without a reachable server the tests skip, unless VIBESOAR_REQUIRE_DB=1 (set in CI). The
``taxii-cti`` instance is demo version 2 of ``connectors`` (``cti-mock`` and its one read
collection), patched in; no configuration loader runs.
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Final

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings
from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_policy.config.connectors.compiler import compile_connectors
from vibesoar_worker.cti_indicators import silver_parameters

ROOT: Final = Path(__file__).resolve().parents[4]
INSTANCE: Final = "cti-mock"
COLLECTION: Final = "ebc76be2-9180-5b2d-810d-269de39a3b17"
RESET: Final = ("DELETE FROM outbox WHERE event_type = 'cti.ingested'", "DELETE FROM cti_reads")

Sessions = async_sessionmaker[AsyncSession]


def demo_v2() -> CompiledConnectors:
    """Demo version 2 of ``connectors``, as shipped."""
    found = {
        path.stem: path.read_bytes()
        for path in sorted((ROOT / "config" / "connectors" / "demo-v2").glob("*.yaml"))
    }
    return compile_connectors(found)


@pytest.fixture
def configured(monkeypatch: pytest.MonkeyPatch) -> None:
    """The ``taxii-cti`` instance ``cti-mock`` in force."""
    compiled = demo_v2()
    monkeypatch.setattr(silver_parameters, "in_force", lambda: compiled)


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _with_database(url: str, name: str) -> str:
    return make_url(url).set(database=name).render_as_string(hide_password=False)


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
    url = _with_database(server, name)
    try:
        upgrade(url)
        yield url
    finally:
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    """Sessions as the database owner, for setup and checks."""
    engine = async_engine(database_url)
    makers = async_sessionmaker(engine, expire_on_commit=False)
    async with makers() as session, session.begin():
        for statement in RESET:
            await session.execute(text(statement))
    yield makers
    await engine.dispose()


@pytest.fixture
async def system(database_url: str, owner: Sessions) -> AsyncIterator[Sessions]:
    """The worker's sessions as ``app_rw``: every transaction in system scope."""
    del owner
    engine = async_engine(database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _set_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield system_sessions(engine)
    await engine.dispose()
