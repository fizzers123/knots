"""Row level security (migration 0004): everything runs as the non-owner role ``app_rw``."""

import asyncio
from collections.abc import Iterable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.activity.policy import get_activity_policy
from vibesoar_api.activity.rls import scope_to_reader
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.enums import Classification, Role
from vibesoar_db.models import ActivityEntry, Ticket
from vibesoar_markdown import Reference
from vibesoar_policy import CID_MASK, TicketView

from .helpers import SET_ROLE_APP_RW, Harness, principal

CID_TICKET = "SEC-INC-47702"
OUTSIDER = principal(group_ids=frozenset())
"""Not in SOC L2, so not even a masked read of the CID ticket (bug 5)."""
GRANTED = principal(group_ids=frozenset(), grants=frozenset({f"ticket:{CID_TICKET}"}))
REVEALED = principal(group_ids=frozenset(), grants=frozenset({f"reveal:ticket:{CID_TICKET}"}))
CLEARED = principal(max_classification=Classification.CID)


@pytest.fixture
def as_app_rw() -> bool:
    return True


class AllowEverything:
    """An application policy that lets everything through, to show what the DB enforces."""

    def view(self, principal: Principal, ticket: LoadedTicket) -> TicketView:
        return TicketView.FULL

    def can_read_ticket(self, principal: Principal, ticket: LoadedTicket) -> bool:
        return True

    def can_comment(self, principal: Principal, ticket: LoadedTicket) -> bool:
        return True

    def may_reveal(self, principal: Principal, ticket: LoadedTicket) -> bool:
        return True

    def entry_ceiling(self, principal: Principal, ticket: LoadedTicket) -> Classification:
        return Classification.CID

    async def visible_references(
        self, session: AsyncSession, principal: Principal, refs: Iterable[Reference]
    ) -> frozenset[Reference]:
        return frozenset(refs)


def comments_url(ticket: str) -> str:
    return f"/api/v1/tickets/{ticket}/comments"


def test_internal_ticket_works_as_app_rw(api: Harness) -> None:
    assert api.client.post(comments_url("SEC-INC-48213"), json={"textMd": "x"}).status_code == 201
    feed = api.client.get("/api/v1/tickets/SEC-INC-48213/activity").json()
    assert feed["total"] == 1


def test_cid_ticket_with_grant_works_as_app_rw(api: Harness) -> None:
    """Writing needs cid clearance in scope; a read grant never writes (policy). A plain
    read grant reads through RLS, masked; a reveal grant unmasks."""
    api.as_user(CLEARED)
    created = api.client.post(comments_url(CID_TICKET), json={"textMd": "first"})
    assert created.status_code == 201
    entry_id = created.json()["id"]
    edit = api.client.patch(f"{comments_url(CID_TICKET)}/{entry_id}", json={"textMd": "second"})
    assert edit.status_code == 200
    for caller, expected in ((GRANTED, CID_MASK), (REVEALED, "second"), (CLEARED, "second")):
        api.as_user(caller)
        feed = api.client.get(f"/api/v1/tickets/{CID_TICKET}/activity").json()
        assert [e["textMd"] for e in feed["items"]] == [expected]
    api.as_user(GRANTED)
    assert api.client.post(comments_url(CID_TICKET), json={"textMd": "x"}).status_code == 403
    html = api.client.post("/api/v1/markdown/preview", json={"textMd": CID_TICKET}).json()
    assert f'href="/tickets/{CID_TICKET}"' in html["html"]


def test_cid_ticket_is_read_masked_by_its_group_as_app_rw(api: Harness) -> None:
    api.as_user(CLEARED)
    api.client.post(comments_url(CID_TICKET), json={"textMd": "Demo Client A called"})
    soc_l2_with_confidential_clearance_reads_masked = principal()
    api.as_user(soc_l2_with_confidential_clearance_reads_masked)
    response = api.client.get(f"/api/v1/tickets/{CID_TICKET}/activity")
    assert response.status_code == 200
    assert "Demo Client A" not in response.text
    [entry] = response.json()["items"]
    assert entry["textMd"] == CID_MASK
    assert "Demo Client A" not in entry["html"]
    assert api.client.post(comments_url(CID_TICKET), json={"textMd": "x"}).status_code == 403
    api.as_user(principal("padmin", frozenset({Role.PLATFORM_ADMIN})))
    assert api.client.get(f"/api/v1/tickets/{CID_TICKET}/activity").status_code == 404


def test_database_hides_cid_ticket_even_if_the_app_policy_allows(
    api: Harness, seeded: Engine
) -> None:
    api.app.dependency_overrides[get_activity_policy] = AllowEverything
    api.as_user(OUTSIDER)
    client: TestClient = api.client
    assert client.post(comments_url(CID_TICKET), json={"textMd": "x"}).status_code == 404
    assert client.get(f"/api/v1/tickets/{CID_TICKET}/activity").status_code == 404
    with seeded.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM activity_entries")).scalar_one() == 0


def test_database_hides_cid_entries_on_a_readable_ticket(api: Harness, seeded: Engine) -> None:
    api.app.dependency_overrides[get_activity_policy] = AllowEverything
    with seeded.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO activity_entries (ticket_id, kind, text_md, classification) "
                "VALUES ('SEC-INC-48213', 'system', 'cid note', 'cid'), "
                "('SEC-INC-48213', 'system', 'plain note', 'internal')"
            )
        )
    feed = api.client.get("/api/v1/tickets/SEC-INC-48213/activity").json()
    assert [e["textMd"] for e in feed["items"]] == ["plain note"]


async def test_reader_scope_hides_cid_ticket(async_engine: AsyncEngine) -> None:
    async with AsyncSession(async_engine) as session, session.begin():
        await session.execute(SET_ROLE_APP_RW)
        await scope_to_reader(session, OUTSIDER)
        assert await session.get(Ticket, CID_TICKET) is None
        assert await session.get(Ticket, "SEC-INC-48213") is not None


async def test_reader_scope_lets_the_group_read_its_cid_ticket(async_engine: AsyncEngine) -> None:
    async with AsyncSession(async_engine) as session, session.begin():
        await session.execute(SET_ROLE_APP_RW)
        await scope_to_reader(session, principal())
        found = await session.scalar(select(Ticket.id).where(Ticket.id == CID_TICKET))
        assert found == CID_TICKET
    async with AsyncSession(async_engine) as session, session.begin():
        await session.execute(SET_ROLE_APP_RW)
        admin = principal("padmin", frozenset({Role.PLATFORM_ADMIN}))
        await scope_to_reader(session, admin)
        assert await session.scalar(select(Ticket.id).where(Ticket.id == CID_TICKET)) is None


async def test_system_writer_writes_cid_notes_as_app_rw(async_engine: AsyncEngine) -> None:
    async with AsyncSession(async_engine) as session, session.begin():
        emit(
            session,
            event_type="ticket.created",
            aggregate_type="ticket",
            aggregate_id=CID_TICKET,
            actor_id="rkeller",
        )
    async with AsyncSession(async_engine, expire_on_commit=False) as session, session.begin():
        await session.execute(SET_ROLE_APP_RW)
        assert await process_pending(session) == 1
    async with AsyncSession(async_engine) as session:
        [note] = list(await session.scalars(select(ActivityEntry)))
    assert note.ticket_id == CID_TICKET
    assert note.classification == "cid"
    assert note.text_md == "R. Keller created this ticket"


def test_scope_is_transaction_local(seeded: Engine, async_engine: AsyncEngine) -> None:
    async def check() -> str | None:
        async with AsyncSession(async_engine) as session:
            async with session.begin():
                await scope_to_reader(session, GRANTED)
            async with session.begin():
                value = await session.scalar(
                    text("SELECT current_setting('vibesoar.ticket_grants', true)")
                )
                return None if value is None else str(value)

    assert asyncio.run(check()) in (None, "")
