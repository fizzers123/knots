"""AN-032: a throwaway database per test session, migrated to head and seeded with
``smoke``, for the CTI indicator sync (copied from ``apps/worker/tests/suppression_sweep``).

The server comes from VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``).
Without a reachable server the tests skip, unless VIBESOAR_REQUIRE_DB=1 (set in CI).
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings

RESET = (
    "DELETE FROM activity_entries WHERE entity_ref LIKE 'ip:198.51.100.%'",
    "DELETE FROM entities WHERE id LIKE 'ip:198.51.100.%'",
    "DELETE FROM outbox",
    "DELETE FROM procrastinate_jobs WHERE task_name LIKE 'vibesoar.cti.%'",
)
"""The tests' own nodes (198.51.100.0/24, which the smoke world never names), their
activity links, and the outbox; the smoke world stays."""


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


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Sessions as the database owner, for setup and checks."""
    engine = async_engine(database_url)
    makers = async_sessionmaker(engine, expire_on_commit=False)
    async with makers() as session, session.begin():
        for statement in RESET:
            await session.execute(text(statement))
    yield makers
    await engine.dispose()


@pytest.fixture
async def system(
    database_url: str, owner: async_sessionmaker[AsyncSession]
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """The worker's sessions: every transaction in system scope."""
    del owner
    engine = async_engine(database_url)
    yield system_sessions(engine)
    await engine.dispose()
