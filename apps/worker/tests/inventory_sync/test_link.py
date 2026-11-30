"""Linking a ticket to the services of its hosts, and the vulnerability due date."""

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_db.models import OutboxEvent, Ticket, TicketService
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.inventory import InventorySync, LinkOutcome, link_ticket_services

CREATED = datetime(2026, 10, 1, 8, 0, tzinfo=UTC)
MakeTicket = Callable[[str, str], Awaitable[str]]


@pytest.fixture
async def synced(sync: InventorySync) -> None:
    report = await sync.run()
    assert report.changed


@pytest.fixture
def make_ticket(sessions: async_sessionmaker[AsyncSession]) -> MakeTicket:
    async def make(ticket_id: str, ticket_type: str) -> str:
        async with sessions() as session, session.begin():
            await apply_system_scope(session)
            session.add(
                Ticket(
                    id=ticket_id,
                    type=ticket_type,
                    title="Fixture",
                    state="open" if ticket_type == "vulnerability" else "new",
                    priority="high",
                    classification="internal",
                    assignment_group_id="smoke-soc",
                    created_at=CREATED,
                )
            )
        return ticket_id

    return make


async def _link(
    sessions: async_sessionmaker[AsyncSession], ticket_id: str, devices: list[str]
) -> LinkOutcome:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        return await link_ticket_services(session, ticket_id, devices)


async def _state(
    sessions: async_sessionmaker[AsyncSession], ticket_id: str
) -> tuple[list[str], datetime | None, list[OutboxEvent]]:
    async with sessions() as session:
        services = sorted(
            await session.scalars(
                select(TicketService.service_id).where(TicketService.ticket_id == ticket_id)
            )
        )
        due = await session.scalar(select(Ticket.due_at).where(Ticket.id == ticket_id))
        events = list(
            await session.scalars(
                select(OutboxEvent).where(
                    OutboxEvent.aggregate_id == ticket_id,
                    OutboxEvent.event_type == "ticket.services_linked",
                )
            )
        )
    return services, due, events


@pytest.mark.usefixtures("synced")
async def test_a_vulnerability_gets_its_services_and_due_date_once(
    sessions: async_sessionmaker[AsyncSession], make_ticket: MakeTicket
) -> None:
    ticket = await make_ticket("SEC-VUL-45518", "vulnerability")

    outcome = await _link(sessions, ticket, ["device:fs-zh01"])

    assert [h.service_id for h in outcome.added] == ["AA-1107"]
    assert outcome.due_at == CREATED + timedelta(days=14)
    services, due, events = await _state(sessions, ticket)
    assert services == ["AA-1107"]
    assert due == CREATED + timedelta(days=14)
    assert len(events) == 1
    payload = events[0].payload
    assert payload["verb"] == "linked the affected services and set the due date"
    assert payload["object"] == (
        "AA-1107 Finance File Services (PROD, tier1); due 2026-10-15 (PROD tier1: 14 days)"
    )
    assert payload["via"] == "servicenow-cmdb"
    assert events[0].actor_id is None

    again = await _link(sessions, ticket, ["device:fs-zh01"])
    assert not again.changed
    assert len((await _state(sessions, ticket))[2]) == 1, "idempotent: no second event"


@pytest.mark.usefixtures("synced")
@pytest.mark.parametrize(
    ("devices", "days"),
    [
        (["device:pay-zh-app01"], 7),
        (["device:pay-zh-d-app01"], 90),
        (["device:pay-zh-d-app01", "device:pay-zh-t-leg01", "device:ebk-zh-web01"], 7),
    ],
    ids=["payments-hub-prod-tier0", "payments-hub-dev", "the-strictest-host"],
)
async def test_the_due_date_follows_environment_and_criticality(
    sessions: async_sessionmaker[AsyncSession],
    make_ticket: MakeTicket,
    devices: list[str],
    days: int,
) -> None:
    ticket = await make_ticket(f"SEC-VUL-6{days:04d}", "vulnerability")
    outcome = await _link(sessions, ticket, devices)
    assert outcome.due_at == CREATED + timedelta(days=days)


@pytest.mark.usefixtures("synced")
async def test_an_existing_due_date_is_kept_and_incidents_get_none(
    sessions: async_sessionmaker[AsyncSession], make_ticket: MakeTicket
) -> None:
    ticket = await make_ticket("SEC-VUL-45519", "vulnerability")
    fixed = datetime(2026, 12, 1, tzinfo=UTC)
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        row = await session.get(Ticket, ticket)
        assert row is not None
        row.due_at = fixed
    outcome = await _link(sessions, ticket, ["device:pay-zh-app01"])
    assert outcome.due_at is None
    assert (await _state(sessions, ticket))[1] == fixed

    incident = await make_ticket("SEC-VUL-45520", "incident")
    outcome = await _link(sessions, incident, ["device:laptop-zh-0412"])
    assert [h.service_id for h in outcome.added] == ["AA-1042"]
    assert outcome.due_at is None
    events = (await _state(sessions, incident))[2]
    assert events[0].payload["verb"] == "linked the affected services"


@pytest.mark.usefixtures("synced")
async def test_hosts_outside_the_inventory_link_nothing(
    sessions: async_sessionmaker[AsyncSession], make_ticket: MakeTicket
) -> None:
    ticket = await make_ticket("SEC-VUL-45521", "vulnerability")
    outcome = await _link(sessions, ticket, ["device:unknown-host"])
    assert not outcome.changed
    assert await _state(sessions, ticket) == ([], None, [])
    assert not (await _link(sessions, "SEC-VUL-99999", ["device:fs-zh01"])).changed
