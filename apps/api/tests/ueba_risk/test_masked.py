"""AN-083: a user's linked work items name what they mask, from the ticket's serialization.

The auditor reads a ``cid`` incident masked (``ticket.read: global``, no ``cid.reveal``);
an L2 analyst of the team that works it, cleared for ``cid``, reads it in full. A masked
priority is withheld, never sent as stored. A real title that equals the marker is text."""

import httpx
from sqlalchemy import text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.routes import API_PREFIX
from vibesoar_contracts.ueba import RiskTicket, UserRisk
from vibesoar_db.models import Ticket
from vibesoar_policy import CID_MASK

from .conftest import CID_INCIDENT, SIGNAL_INCIDENT, Caller, make_principal

RISK = f"{API_PREFIX}/ueba/users/u10227/risk"
CLEARED = make_principal(
    "rkeller", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CID
)


async def _linked(client: httpx.AsyncClient) -> dict[str, RiskTicket]:
    response = await client.get(RISK)
    assert response.status_code == 200, response.text
    return {t.id: t for t in UserRisk.model_validate(response.json()).tickets}


async def _set(session: AsyncSession, ticket_id: str, **values: object) -> None:
    await session.execute(text("RESET ROLE"))
    await session.execute(update(Ticket).where(Ticket.id == ticket_id).values(**values))
    await session.flush()
    await session.execute(text("SET LOCAL ROLE app_rw"))


async def test_the_auditor_gets_the_masked_title_named(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("aweber")
    item = (await _linked(client))[CID_INCIDENT]
    assert item.title == CID_MASK
    assert [str(f) for f in item.masked_fields] == ["title"]
    assert item.priority is not None, "priority is no CID field of this incident"


async def test_a_masked_priority_is_withheld_and_named(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _set(session, CID_INCIDENT, cid_fields=["title", "priority"])
    caller.use("aweber")
    item = (await _linked(client))[CID_INCIDENT]
    assert (item.priority, [str(f) for f in item.masked_fields]) == (None, ["title", "priority"])


async def test_a_cleared_reader_gets_the_text_and_an_empty_list(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _set(session, CID_INCIDENT, cid_fields=["title", "priority"])
    caller.principal = CLEARED
    item = (await _linked(client))[CID_INCIDENT]
    assert (item.title, item.masked_fields) == ("Demo Client List B exported", [])
    assert item.priority is not None


async def test_a_real_title_that_reads_like_the_marker_is_text(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await _set(session, SIGNAL_INCIDENT, title=CID_MASK)
    item = (await _linked(client))[SIGNAL_INCIDENT]
    assert (item.title, item.masked_fields) == (CID_MASK, [])
