"""A fresh database per test session (pattern of ``apps/worker/tests/enrichment``) plus the
CMDB mock registered in an SDK registry. Every test starts without inventory data.

The server comes from VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``).
Without a reachable server the DB tests skip, unless VIBESOAR_REQUIRE_DB=1 (set in CI).
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import delete, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import ServiceNowCmdbMock
from vibesoar_connectors_mock.servicenow_cmdb import OWNERS
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import OutboxEvent, Service, Ticket, TicketService, User
from vibesoar_db.seed import run_scenario as seed_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_worker.inventory import InventorySync

NOW = datetime(2026, 10, 30, 9, 0, tzinfo=UTC)


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def server_url() -> str:
    return _server_url()


@pytest.fixture(scope="session")
def database_url(server_url: str) -> Iterator[str]:
    name = f"vibesoar_test_inv_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server_url, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server_url).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        engine = sync_engine(url)
        try:
            with Session(engine) as session, session.begin():
                seed_scenario("smoke", session)
        finally:
            engine.dispose()
        yield url
    finally:
        with psycopg.connect(server_url, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Sessions on an empty inventory: no tickets, graph, tables, owners or events."""
    engine = async_engine(database_url)
    maker = async_sessionmaker(engine, expire_on_commit=False)
    async with maker() as session, session.begin():
        await session.execute(delete(TicketService))
        await session.execute(delete(Ticket).where(Ticket.id.like("SEC-VUL-%")))
        await session.execute(text("DELETE FROM entities"))
        await session.execute(delete(Service))
        await session.execute(delete(User).where(User.id.in_(list(OWNERS))))
        await session.execute(delete(OutboxEvent))
    yield maker
    await engine.dispose()


@pytest.fixture
def cmdb() -> ServiceNowCmdbMock:
    return ServiceNowCmdbMock()


@pytest.fixture
async def registry(cmdb: ServiceNowCmdbMock) -> ConnectorRegistry:
    registry = ConnectorRegistry()
    await registry.register(cmdb)
    return registry


@pytest.fixture
def sync(sessions: async_sessionmaker[AsyncSession], registry: ConnectorRegistry) -> InventorySync:
    return InventorySync(sessions, registry, now=lambda: NOW)
