"""A fresh database per test session (pattern of ``packages/db/tests/conftest.py``) plus the
SEC-INC-48213 world: the mock suite with the scenario replayed, registered in an SDK
registry, and a fixture incident in the database.

The server comes from VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``).
Without a reachable server the DB tests skip, unless VIBESOAR_REQUIRE_DB=1 (set in CI).
"""

import os
import secrets
from collections.abc import AsyncIterator, Awaitable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

import procrastinate
import psycopg
import pytest
from psycopg import sql
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import MockSuite, build_suite, run_scenario
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import ActivityEntry, ContextSection, OutboxEvent, Ticket
from vibesoar_db.seed import run_scenario as seed_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_worker.app import app
from vibesoar_worker.enrichment import EnrichmentService, runtime

HERE = Path(__file__).parent


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """BD-008: every test here runs alone in the serial step of ``make py-test``.

    The enrichment runs on wall-clock budgets (``budget_seconds``, ``pivot_wait_seconds``),
    which another pytest-xdist worker on the machine can exhaust. Before ``-m`` selects.
    """
    for item in items:
        if item.path.is_relative_to(HERE):
            item.add_marker(pytest.mark.serial)


INCIDENT = "SEC-INC-48213"
INCIDENT_TITLE = "Credential stealer on LAPTOP-ZH-0412, contained by Defender"
GROUP = "smoke-soc"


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
            seed_scenario("smoke", session)
    finally:
        engine.dispose()


@pytest.fixture(scope="session")
def server_url() -> str:
    return _server_url()


@pytest.fixture(scope="session")
def database_url(server_url: str) -> Iterator[str]:
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server_url, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = _with_database(server_url, name)
    try:
        upgrade(url)
        _seed(url)
        yield url
    finally:
        with psycopg.connect(server_url, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
def psycopg_url(database_url: str) -> str:
    return make_url(database_url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = async_engine(database_url)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


class MakeTicket(Protocol):
    def __call__(
        self,
        ticket_id: str,
        *,
        title: str = ...,
        description_md: str = ...,
        ticket_type: str = ...,
        state: str = ...,
        classification: str = ...,
        created_at: datetime | None = ...,
        entity_refs: tuple[str, ...] = ...,
    ) -> Awaitable[str]: ...


@pytest.fixture
def make_ticket(sessions: async_sessionmaker[AsyncSession]) -> MakeTicket:
    """Create (or reset) a ticket: its sections, activity and outbox events are removed."""

    async def make(
        ticket_id: str,
        *,
        title: str = "Fixture ticket",
        description_md: str = "",
        ticket_type: str = "incident",
        state: str = "new",
        classification: str = "confidential",
        created_at: datetime | None = None,
        entity_refs: tuple[str, ...] = (),
    ) -> str:
        async with sessions() as session, session.begin():
            for model, column in (
                (ContextSection, ContextSection.ticket_id),
                (ActivityEntry, ActivityEntry.ticket_id),
                (OutboxEvent, OutboxEvent.aggregate_id),
            ):
                await session.execute(delete(model).where(column == ticket_id))
            await session.execute(delete(Ticket).where(Ticket.id == ticket_id))
            await session.execute(
                insert(Ticket).values(
                    id=ticket_id,
                    type=ticket_type,
                    title=title,
                    description_md=description_md,
                    state=state,
                    priority="high",
                    classification=classification,
                    assignment_group_id=GROUP,
                    created_at=created_at or datetime.now(UTC),
                )
            )
            for ref in entity_refs:
                session.add(
                    ActivityEntry(
                        ticket_id=ticket_id,
                        kind="system",
                        text_md="Defender alert correlated",
                        entity_ref=ref,
                        classification=classification,
                    )
                )
        return ticket_id

    return make


@pytest.fixture
async def incident(make_ticket: MakeTicket) -> str:
    """The fixture incident as detection (VS-020) would create it, without sections."""
    return await make_ticket(INCIDENT, title=INCIDENT_TITLE, state="contained")


@dataclass
class World:
    suite: MockSuite
    registry: ConnectorRegistry
    alert_entity_ids: list[str]
    """What detection would pass with the deferral: the entities of the Defender alert."""


@pytest.fixture
async def world() -> World:
    suite = build_suite()
    result = await run_scenario("sec-inc-48213", suite=suite)
    assert result.alert is not None
    registry = ConnectorRegistry()
    await suite.register(registry)
    return World(suite, registry, [suite_device(), *result.alert.entity_ids])


def suite_device() -> str:
    return "device:laptop-zh-0412"


@pytest.fixture
def service(sessions: async_sessionmaker[AsyncSession], world: World) -> EnrichmentService:
    return EnrichmentService(sessions, world.registry, budget_seconds=5.0, pivot_wait_seconds=2.0)


@pytest.fixture
async def queue_app(
    psycopg_url: str, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[procrastinate.App]:
    """The queue app without its periodic tasks: the periodic sweep is tested on its own,
    and here it must not defer jobs by itself."""
    monkeypatch.setattr(app.periodic_registry, "periodic_tasks", {})
    with app.replace_connector(procrastinate.PsycopgConnector(conninfo=psycopg_url)):
        async with app.open_async():
            yield app


@pytest.fixture
def wired(service: EnrichmentService) -> Iterator[EnrichmentService]:
    runtime.configure(service)
    yield service
    runtime.configure(None)
