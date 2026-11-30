"""Enrichment adds the service context of a ticket's hosts (KN-012), and a CMDB outage
never degrades a context section (NFR-12)."""

from collections.abc import AsyncIterator

import pytest
from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connectors_mock import FailureMode, demo
from vibesoar_connectors_mock.servicenow_cmdb import OWNERS
from vibesoar_contracts.enums import ContextStatus
from vibesoar_db.models import OutboxEvent, Provenance, Service, TicketService, User
from vibesoar_worker.enrichment import EnrichmentService
from vibesoar_worker.inventory import InventorySync

from .conftest import INCIDENT, INCIDENT_TITLE, MakeTicket, World
from .test_pipeline import assert_complete, sections


@pytest.fixture
async def inventory(
    sessions: async_sessionmaker[AsyncSession], world: World
) -> AsyncIterator[InventorySync]:
    """The CMDB synced into the database; removed again afterwards so the other
    enrichment tests see the graph they expect. A rule the enrichment resolved into the
    graph meanwhile (BD-006) records an owner only once the sync made that person known:
    that provenance goes with the owners."""
    sync = InventorySync(sessions, world.registry)
    assert (await sync.run()).status is ContextStatus.OK
    yield sync
    async with sessions() as session, session.begin():
        await session.execute(delete(TicketService))
        await session.execute(text("DELETE FROM entities WHERE 'servicenow-cmdb' = ANY(sources)"))
        await session.execute(delete(Service))
        await session.execute(
            delete(Provenance).where(Provenance.business_owner_id.in_(list(OWNERS)))
        )
        await session.execute(delete(User).where(User.id.in_(list(OWNERS))))


async def _linked(sessions: async_sessionmaker[AsyncSession], ticket_id: str) -> list[str]:
    async with sessions() as session:
        return sorted(
            await session.scalars(
                select(TicketService.service_id).where(TicketService.ticket_id == ticket_id)
            )
        )


@pytest.mark.usefixtures("inventory")
async def test_enrichment_links_the_workplace_service_of_the_laptop(
    service: EnrichmentService,
    sessions: async_sessionmaker[AsyncSession],
    make_ticket: MakeTicket,
    world: World,
) -> None:
    ticket = await make_ticket(INCIDENT, title=INCIDENT_TITLE, state="contained")

    report = await service.enrich(ticket, entity_ids=world.alert_entity_ids)

    assert report is not None
    assert report.services_linked == ["AA-1042"]
    assert await _linked(sessions, ticket) == ["AA-1042"]
    assert_complete(await sections(sessions, ticket))
    async with sessions() as session:
        notes = list(
            await session.scalars(
                select(OutboxEvent.payload).where(
                    OutboxEvent.aggregate_id == ticket,
                    OutboxEvent.event_type == "ticket.services_linked",
                )
            )
        )
    assert notes == [
        {
            "verb": "linked the affected services",
            "object": "AA-1042 Client Workplace (PROD, tier2)",
            "via": "servicenow-cmdb",
            "viaLabel": "ServiceNow CMDB",
            "serviceIds": ["AA-1042"],
        }
    ]

    again = await service.enrich(ticket, entity_ids=world.alert_entity_ids)
    assert again is not None
    assert again.services_linked == []


async def test_a_cmdb_outage_degrades_no_context_section(
    inventory: InventorySync,
    service: EnrichmentService,
    sessions: async_sessionmaker[AsyncSession],
    make_ticket: MakeTicket,
    world: World,
) -> None:
    world.suite.servicenow_cmdb.inject_failure(FailureMode.UNREACHABLE)
    assert (await inventory.run()).status is ContextStatus.DEGRADED
    ticket = await make_ticket(
        INCIDENT, title=INCIDENT_TITLE, state="contained", entity_refs=(demo.FILE_SERVER,)
    )

    report = await service.enrich(ticket, entity_ids=world.alert_entity_ids)

    assert report is not None
    assert_complete(await sections(sessions, ticket))
    assert report.services_linked == ["AA-1042", "AA-1107"], "from the last synced inventory"
