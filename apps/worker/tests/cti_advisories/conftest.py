"""AN-033: a throwaway database per test session, migrated to head and seeded with the
``demo`` scenario (its inventory: ``LAPTOP-ZH-0412`` with CVE-2025-0411), for the CTI
advisory step (pattern of ``apps/worker/tests/cti_indicators``).

The server comes from VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``).
Without a reachable server the tests skip, unless VIBESOAR_REQUIRE_DB=1 (set in CI). The
database is dropped at the end of the session.

Each test starts from the demo world: the CTI advisories of earlier tests, their notes and
clocks, the Silver CTI report rows, the outbox and the step's queued jobs are removed.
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
from vibesoar_worker.cti_advisories import tasks

CTI_TICKETS = "SELECT id FROM tickets WHERE source = 'taxii-cti'"
RESET = (
    f"DELETE FROM activity_entries WHERE ticket_id IN ({CTI_TICKETS})",  # noqa: S608 - constants
    f"DELETE FROM ticket_sla_clocks WHERE ticket_id IN ({CTI_TICKETS})",  # noqa: S608 - constants
    f"DELETE FROM advisory_applicability WHERE ticket_id IN ({CTI_TICKETS})",  # noqa: S608 - constants
    "DELETE FROM tickets WHERE source = 'taxii-cti'",
    "DELETE FROM silver_records WHERE dataset = 'cti_reports'",
    "DELETE FROM outbox",
    "DELETE FROM procrastinate_jobs WHERE task_name LIKE 'vibesoar.cti.%'",
)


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
            run_scenario("demo", session)
    finally:
        engine.dispose()


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_an033_{secrets.token_hex(4)}"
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
    tasks.configure(None)
    await engine.dispose()
