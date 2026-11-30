"""A throwaway database per test session, migrated to head and seeded with ``smoke``.

Copied from ``packages/db/tests/conftest.py``. The server comes from
VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``). Without a reachable
server the tests skip, unless VIBESOAR_REQUIRE_DB=1 (set in CI).

Detection runs as ``app_rw`` here, like in a deployment, so row level security on
``tickets`` applies (the owner would bypass it).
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
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_worker.connectors import budgets as rate_budgets

RESET = (
    "TRUNCATE suppression_matches, suppression_revisions, suppressions CASCADE",
    "DELETE FROM ticket_sla_clocks",
    "DELETE FROM tickets",
    "DELETE FROM edges",
    "DELETE FROM entity_aliases",
    "DELETE FROM entities",
    "DELETE FROM outbox",
    "DELETE FROM step_providers",
    "TRUNCATE decisions, flow_runs, flow_versions, flows CASCADE",
)
"""Detection data only (and KNOTS Simple Detection's decisions and flows); the smoke users,
group and SLA policy stay. FT-030: suppressions are never deleted (a trigger), so the owner
truncates them; the cascade reaches only ``signals``, which ``clear_signals`` emptied
already."""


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


@pytest.fixture(autouse=True)
def _fresh_rate_budgets() -> Iterator[None]:
    """Every test starts with empty process rate budgets (NB-094): a budget another test
    declared (a process runtime on the shipped capabilities) would pace this test's polls
    on the real clock while the test moves its own."""
    rate_budgets.install(None)
    yield
    rate_budgets.install(None)
