"""The pipeline against the database and the replayed SEC-INC-48213 mocks."""

import asyncio
import secrets
import time
from collections.abc import AsyncIterator

import procrastinate
import psycopg
import pytest
from psycopg import sql
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import FailureMode, demo
from vibesoar_contracts.context import ContextSection
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus
from vibesoar_db.engine import async_engine
from vibesoar_db.models import ContextSection as ContextRow
from vibesoar_db.models import Entity, EntityAlias, OutboxEvent
from vibesoar_worker.enrichment import QUEUE, EnrichmentService, defer_enrichment

from .conftest import INCIDENT, MakeTicket, World

K = ContextSectionKind
ALL_KINDS = set(ContextSectionKind)
ACCEPTANCE_SECONDS = 15.0


async def sections(
    sessions: async_sessionmaker[AsyncSession], ticket_id: str
) -> dict[ContextSectionKind, ContextSection]:
    async with sessions() as session:
        rows = await session.scalars(select(ContextRow).where(ContextRow.ticket_id == ticket_id))
        return {
            ContextSectionKind(row.kind): ContextSection.model_validate(
                {
                    "kind": row.kind,
                    "status": row.status,
                    "source": row.source,
                    "fetched_at": row.fetched_at,
                    "message": row.message,
                    "data": row.data,
                }
            )
            for row in rows
        }


async def events(sessions: async_sessionmaker[AsyncSession], ticket_id: str) -> list[OutboxEvent]:
    async with sessions() as session:
        rows = await session.scalars(
            select(OutboxEvent)
            .where(
                OutboxEvent.aggregate_id == ticket_id, OutboxEvent.event_type == "ticket.enriched"
            )
            .order_by(OutboxEvent.id)
        )
        return list(rows)


async def run_worker(queue_app: procrastinate.App) -> None:
    await queue_app.run_worker_async(
        queues=[QUEUE], wait=False, install_signal_handlers=False, listen_notify=False
    )


def assert_complete(found: dict[ContextSectionKind, ContextSection]) -> None:
    assert set(found) == ALL_KINDS
    for kind, section in found.items():
        assert section.status is ContextStatus.OK, (kind, section.message)
        assert section.source is not None
        assert section.fetched_at is not None


async def test_sec_inc_48213_shows_all_seven_sections_within_15_seconds(
    queue_app: procrastinate.App,
    wired: EnrichmentService,
    incident: str,
    world: World,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    started = time.monotonic()
    await defer_enrichment(incident, entity_ids=world.alert_entity_ids)
    await run_worker(queue_app)
    elapsed = time.monotonic() - started

    found = await sections(sessions, incident)
    assert_complete(found)
    assert elapsed < ACCEPTANCE_SECONDS

    expected_sources = {
        K.ENDPOINT: "defender-endpoint",
        K.NETWORK: "fortinac",
        K.EMAIL: "defender-office",
        K.SANDBOX: "anyrun",
        K.IDENTITY_RISK: "entra-id",
        K.VULNERABILITIES: "tenable",
        K.ACCESS: "active-directory",
    }
    assert {kind: s.source for kind, s in found.items()} == expected_sources
    rules = found[K.NETWORK].data["rules"]
    assert isinstance(rules, list)
    assert any(
        isinstance(rule, dict)
        and rule.get("entityId") == demo.RULE_88
        and rule.get("provenanceLink")
        == {"objectId": demo.RULE_88, "requestTicketId": demo.FIREWALL_REQUEST_ID}
        for rule in rules
    )


async def test_all_seven_sections_from_a_single_device_reference(
    service: EnrichmentService,
    make_ticket: MakeTicket,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    """No ids with the job: the activity entry names the laptop, the alert names the rest."""
    ticket = await make_ticket(INCIDENT, title="Malware contained", entity_refs=(demo.LAPTOP,))

    report = await service.enrich(ticket)

    assert report is not None
    assert report.elapsed_seconds < ACCEPTANCE_SECONDS
    assert_complete(await sections(sessions, ticket))
    assert {"user:jmeier", demo.MAIL_ID, demo.FILE_ZIP} <= set(report.subjects)


@pytest.mark.parametrize("mode", [FailureMode.UNREACHABLE, FailureMode.SERVER_ERROR])
async def test_tenable_off_degrades_only_the_vulnerabilities_section(
    service: EnrichmentService,
    incident: str,
    world: World,
    sessions: async_sessionmaker[AsyncSession],
    mode: FailureMode,
) -> None:
    world.suite.tenable.inject_failure(mode)

    await service.enrich(incident, entity_ids=world.alert_entity_ids)

    found = await sections(sessions, incident)
    assert set(found) == ALL_KINDS
    vulns = found.pop(K.VULNERABILITIES)
    assert vulns.status is ContextStatus.DEGRADED
    assert vulns.source == "tenable"
    assert vulns.fetched_at is not None
    assert vulns.message is not None
    assert vulns.message.startswith("tenable:")
    for kind, section in found.items():
        assert section.status is ContextStatus.OK, kind


async def test_a_hanging_tenable_is_cut_off_by_the_budget_and_saved_last(
    sessions: async_sessionmaker[AsyncSession],
    world: World,
    incident: str,
) -> None:
    world.suite.tenable.inject_failure(FailureMode.TIMEOUT, hang_seconds=60)
    service = EnrichmentService(sessions, world.registry, budget_seconds=2.0)

    task = asyncio.create_task(service.enrich(incident, entity_ids=world.alert_entity_ids))
    await asyncio.sleep(1.0)
    midway = await sections(sessions, incident)
    report = await task

    assert midway[K.VULNERABILITIES].status is ContextStatus.PENDING
    assert midway[K.ENDPOINT].status is ContextStatus.OK, "sections are saved as they finish"
    assert report is not None
    assert report.elapsed_seconds < 3.0
    found = await sections(sessions, incident)
    assert found[K.VULNERABILITIES].status is ContextStatus.DEGRADED
    assert found[K.VULNERABILITIES].message == "tenable: no answer within 2 s"
    assert all(s.status is ContextStatus.OK for k, s in found.items() if k != K.VULNERABILITIES)


async def test_refreshing_one_section_leaves_the_others_alone(
    service: EnrichmentService,
    incident: str,
    world: World,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    world.suite.tenable.inject_failure(FailureMode.UNREACHABLE)
    await service.enrich(incident, entity_ids=world.alert_entity_ids)
    before = await sections(sessions, incident)
    world.suite.tenable.clear_failure()

    report = await service.enrich(
        incident, entity_ids=world.alert_entity_ids, kinds=[K.VULNERABILITIES]
    )

    assert report is not None
    assert set(report.sections) == {K.VULNERABILITIES}
    after = await sections(sessions, incident)
    assert after[K.VULNERABILITIES].status is ContextStatus.OK
    assert after[K.ENDPOINT].fetched_at == before[K.ENDPOINT].fetched_at


async def test_sandbox_alone_still_gets_the_files_found_by_its_dependencies(
    service: EnrichmentService,
    make_ticket: MakeTicket,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    ticket = await make_ticket(INCIDENT, entity_refs=(demo.LAPTOP,))
    await service.enrich(ticket, kinds=[K.SANDBOX])
    found = await sections(sessions, ticket)
    assert set(found) == {K.SANDBOX}
    assert found[K.SANDBOX].status is ContextStatus.OK
    assert found[K.SANDBOX].data["verdict"] == "malicious"


async def test_a_connector_that_is_not_configured_is_unavailable(
    sessions: async_sessionmaker[AsyncSession], world: World, incident: str
) -> None:
    registry = ConnectorRegistry()
    for mock in world.suite.all():
        if mock.connector_id != "tenable":
            await registry.register(mock)
    service = EnrichmentService(sessions, registry, budget_seconds=5.0)

    await service.enrich(incident, entity_ids=world.alert_entity_ids)

    found = await sections(sessions, incident)
    assert found[K.VULNERABILITIES].status is ContextStatus.UNAVAILABLE
    assert found[K.VULNERABILITIES].message == "tenable: connector is not configured"
    assert all(s.status is ContextStatus.OK for k, s in found.items() if k != K.VULNERABILITIES)


async def test_defender_down_degrades_endpoint_only_when_the_ticket_names_the_rest(
    service: EnrichmentService,
    incident: str,
    world: World,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    world.suite.defender_endpoint.inject_failure(FailureMode.UNREACHABLE)

    await service.enrich(incident, entity_ids=world.alert_entity_ids)

    found = await sections(sessions, incident)
    assert found.pop(K.ENDPOINT).status is ContextStatus.DEGRADED
    assert all(s.status is ContextStatus.OK for s in found.values())


async def test_a_ticket_without_subjects_gets_unavailable_sections(
    service: EnrichmentService,
    make_ticket: MakeTicket,
    sessions: async_sessionmaker[AsyncSession],
    world: World,
) -> None:
    ticket = await make_ticket("SEC-INC-90001", title="Suspicious behaviour, details to follow")
    await service.enrich(ticket)
    found = await sections(sessions, ticket)
    assert set(found) == ALL_KINDS
    assert {s.status for s in found.values()} == {ContextStatus.UNAVAILABLE}
    assert found[K.ENDPOINT].message == "No device on this ticket."
    assert world.suite.defender_endpoint.operations == [
        "health",
        "fetch_events",
        "fetch_inventory",
    ], "no product was queried for a ticket that names nothing"


async def test_unknown_ticket_is_ignored(
    service: EnrichmentService, sessions: async_sessionmaker[AsyncSession]
) -> None:
    assert await service.enrich("SEC-INC-99999999") is None
    assert await sections(sessions, "SEC-INC-99999999") == {}


async def test_invalid_entity_ids_are_ignored(
    service: EnrichmentService, incident: str, world: World
) -> None:
    report = await service.enrich(
        incident, entity_ids=["device:../../etc", "file:nothex", "user:'--", demo.LAPTOP]
    )
    assert report is not None
    assert "device:../../etc" not in report.subjects
    assert not any(s.startswith("file:nothex") for s in report.subjects)


async def test_hostname_in_the_title_resolves_through_the_entity_graph(
    service: EnrichmentService,
    make_ticket: MakeTicket,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    async with sessions() as session, session.begin():
        await session.execute(
            insert(Entity)
            .values(id=demo.LAPTOP, kind="device", display_name=demo.LAPTOP_NAME)
            .on_conflict_do_nothing()
        )
        await session.execute(
            insert(EntityAlias)
            .values(alias=demo.LAPTOP, entity_id=demo.LAPTOP, source="defender-endpoint")
            .on_conflict_do_nothing()
        )
    ticket = await make_ticket(
        "SEC-INC-90002",
        title=f"Malware on {demo.LAPTOP_NAME}",
        description_md="Allowed by rule #88 from FW-REQ-31402.",
    )

    report = await service.enrich(ticket, kinds=[K.ENDPOINT])

    assert report is not None
    assert demo.LAPTOP in report.subjects
    assert "device:fw-req-31402" not in report.subjects
    assert report.sections[K.ENDPOINT].status is ContextStatus.OK


async def test_one_enriched_event_per_change_without_section_data(
    service: EnrichmentService,
    incident: str,
    world: World,
    sessions: async_sessionmaker[AsyncSession],
) -> None:
    await service.enrich(incident, entity_ids=world.alert_entity_ids)
    await service.enrich(incident, entity_ids=world.alert_entity_ids)
    assert len(await events(sessions, incident)) == 1, "an unchanged re-run is silent"

    world.suite.tenable.inject_failure(FailureMode.UNREACHABLE)
    await service.enrich(incident, entity_ids=world.alert_entity_ids)

    written = await events(sessions, incident)
    assert len(written) == 2
    first, second = (event.payload for event in written)
    assert set(first) == {"verb", "object", "via", "sections", "sources"}
    assert first["object"] == "7 of 7 context sections"
    assert second["object"] == "6 of 7 context sections, degraded: vulnerabilities"
    assert written[0].aggregate_type == "ticket"
    assert written[0].actor_id is None
    serialised = str(second)
    assert "jmeier" not in serialised
    assert demo.LAPTOP_IP not in serialised


@pytest.fixture
async def app_rw_sessions(
    database_url: str, server_url: str
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """A non-owner login in ``app_rw``: row level security applies, as in production."""
    role = f"vs_enrich_{secrets.token_hex(4)}"
    password = secrets.token_urlsafe(18)
    with psycopg.connect(server_url, autocommit=True) as admin:
        admin.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} IN ROLE app_rw").format(
                sql.Identifier(role), sql.Literal(password)
            )
        )
    url = make_url(database_url).set(username=role, password=password)
    engine = async_engine(url.render_as_string(hide_password=False))
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()
        with psycopg.connect(server_url, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))


async def test_enrichment_works_under_row_level_security_as_system_writer(
    app_rw_sessions: async_sessionmaker[AsyncSession],
    sessions: async_sessionmaker[AsyncSession],
    make_ticket: MakeTicket,
    world: World,
) -> None:
    ticket = await make_ticket(INCIDENT, classification="cid", entity_refs=(demo.LAPTOP,))
    async with app_rw_sessions() as session:
        hidden = await session.scalar(
            text("SELECT count(*) FROM tickets WHERE id = :t"), {"t": ticket}
        )
    assert hidden == 0, "without the system scope the CID ticket is invisible"

    service = EnrichmentService(app_rw_sessions, world.registry, budget_seconds=5.0)
    report = await service.enrich(ticket)

    assert report is not None
    assert_complete(await sections(sessions, ticket))
