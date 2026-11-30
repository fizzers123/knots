"""Acceptance (LV-010, NFR-12): enrichment over HTTP fills every section from the mock world,
and with the world killed it degrades the sections only: the ticket stays as it was.

A fresh database per module (the pattern of ``tests/enrichment/conftest.py``). Without a
reachable server the test skips, unless VIBESOAR_REQUIRE_DB=1 (set in CI).
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path

import httpx
import psycopg
import pytest
from psycopg import sql
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import ConnectorRegistry, DevFileSecretsProvider
from vibesoar_connector_sdk.http import HttpPolicy
from vibesoar_connectors_mock import build_suite, demo, ensure_dev_secrets, run_scenario
from vibesoar_connectors_mock.remote import connect_suite, world_transport
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import ContextSection, Ticket
from vibesoar_db.seed import run_scenario as seed_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker.enrichment import EnrichmentService

INCIDENT = "SEC-INC-48213"
EXPECTED_SOURCES = {
    ContextSectionKind.ENDPOINT: "defender-endpoint",
    ContextSectionKind.NETWORK: "fortinac",
    ContextSectionKind.EMAIL: "defender-office",
    ContextSectionKind.SANDBOX: "anyrun",
    ContextSectionKind.IDENTITY_RISK: "entra-id",
    ContextSectionKind.VULNERABILITIES: "tenable",
    ContextSectionKind.ACCESS: "active-directory",
}


@pytest.fixture(scope="module")
def database_url() -> Iterator[str]:
    server = os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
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
                seed_scenario("smoke", session)
        finally:
            engine.dispose()
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = async_engine(database_url)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


async def _ticket(sessions: async_sessionmaker[AsyncSession]) -> None:
    async with sessions() as session, session.begin():
        await session.execute(
            insert(Ticket)
            .values(
                id=INCIDENT,
                type="incident",
                title="Credential stealer on LAPTOP-ZH-0412, contained by Defender",
                description_md="",
                state="contained",
                priority="high",
                classification="confidential",
                assignment_group_id="smoke-soc",
                created_at=datetime.now(UTC),
            )
            .on_conflict_do_nothing()
        )


async def _sections(
    sessions: async_sessionmaker[AsyncSession],
) -> dict[ContextSectionKind, tuple[str, str | None, str | None]]:
    async with sessions() as session:
        rows = await session.scalars(
            select(ContextSection).where(ContextSection.ticket_id == INCIDENT)
        )
        return {ContextSectionKind(r.kind): (r.status, r.source, r.message) for r in rows}


async def test_enrichment_over_http_then_with_the_world_killed(
    sessions: async_sessionmaker[AsyncSession], tmp_path: Path
) -> None:
    """Once the world is killed nothing listens any more: every section degrades and the
    enrichment still returns."""
    secrets_file = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(secrets_file)
    admin_file = tmp_path / "mock-world-admin.json"
    ensure_world_secrets(secrets_file, admin_file)
    provider = DevFileSecretsProvider(secrets_file)
    suite = build_suite()
    result = await run_scenario("sec-inc-48213", suite=suite)
    assert result.alert is not None
    entity_ids = [demo.LAPTOP, *result.alert.entity_ids]
    worlds = Worlds(World("prod", suite, build_sources(generate=False), "inventory", "off"))
    app = create_app(
        MockWorldSettings(),
        secrets_provider=provider,
        admin_secrets=DevFileSecretsProvider(admin_file),
        worlds=worlds,
    )
    asgi = httpx.ASGITransport(app=app)
    await _ticket(sessions)

    alive = ConnectorRegistry(redactor=provider.redactor)
    await connect_suite(world_transport("http://mock-world", provider, transport=asgi)).register(
        alive
    )
    service = EnrichmentService(sessions, alive, budget_seconds=10.0, pivot_wait_seconds=2.0)
    await service.enrich(INCIDENT, entity_ids=entity_ids)

    found = await _sections(sessions)
    assert {kind: source for kind, (_s, source, _m) in found.items()} == EXPECTED_SOURCES
    assert {status for status, _source, _m in found.values()} == {ContextStatus.OK.value}

    policy = HttpPolicy(timeout_seconds=1.0, max_retries=1)
    dead = ConnectorRegistry(redactor=provider.redactor)
    await connect_suite(world_transport("http://127.0.0.1:1", provider, policy=policy)).register(
        dead
    )
    killed = EnrichmentService(sessions, dead, budget_seconds=10.0, pivot_wait_seconds=0.5)
    await killed.enrich(INCIDENT, entity_ids=entity_ids)

    after = await _sections(sessions)
    assert set(after) == set(EXPECTED_SOURCES)
    for kind, (status, _source, message) in after.items():
        assert status == ContextStatus.DEGRADED.value, kind
        assert message is not None
        assert "mock-world" in message, kind
    async with sessions() as session:
        ticket = await session.get(Ticket, INCIDENT)
        assert ticket is not None
        assert ticket.state == "contained"
