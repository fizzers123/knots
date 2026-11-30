"""``maskedFields`` on tickets and context sections (AN-079, NFR-07): a reader without need
to know gets the name of every replaced value, a cleared reader an empty list, and a real
text that equals the marker is never named."""

import httpx
from sqlalchemy import select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import Ticket as TicketRow
from vibesoar_policy import CID_MASK

from .conftest import CID_INCIDENT, INCIDENT, Caller

MASKED = ["title", "descriptionMd"]


async def _store(session: AsyncSession, **values: str) -> None:
    """Change the stored ``cid`` ticket (row level security: a ``cid`` session)."""
    await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
    await session.execute(update(TicketRow).where(TicketRow.id == CID_INCIDENT).values(**values))
    stored = await session.scalar(select(TicketRow).where(TicketRow.id == CID_INCIDENT))
    assert stored is not None
    assert all(getattr(stored, k) == v for k, v in values.items())


async def _listed(client: httpx.AsyncClient, ticket_id: str) -> dict[str, object]:
    [item] = [t for t in (await client.get("/tickets")).json()["items"] if t["id"] == ticket_id]
    assert isinstance(item, dict)
    return item


async def test_a_reader_without_need_to_know_gets_every_masked_field(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    uncleared_group_member_and_auditor = ("rkeller", "aweber")
    for name in uncleared_group_member_and_auditor:
        caller.use(name)
        body = (await client.get(f"/tickets/{CID_INCIDENT}")).json()
        assert (body["title"], body["descriptionMd"]) == (CID_MASK, CID_MASK), name
        assert body["maskedFields"] == MASKED, name
        assert (await _listed(client, CID_INCIDENT))["maskedFields"] == MASKED, name


async def test_a_cleared_reader_gets_an_empty_list(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """skaufmann is cleared and works the queue."""
    caller.use("skaufmann")
    body = (await client.get(f"/tickets/{CID_INCIDENT}")).json()
    assert body["descriptionMd"].startswith("Client Example")
    assert body["maskedFields"] == []
    assert (await _listed(client, CID_INCIDENT))["maskedFields"] == []
    caller.use("rkeller")
    assert (await client.get(f"/tickets/{INCIDENT}")).json()["maskedFields"] == []


async def test_a_real_text_equal_to_the_marker_is_not_named(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _store(session, title=CID_MASK)
    caller.use("skaufmann")
    body = (await client.get(f"/tickets/{CID_INCIDENT}")).json()
    assert body["title"] == CID_MASK
    assert body["maskedFields"] == []
    caller.use("aweber")
    assert (await client.get(f"/tickets/{CID_INCIDENT}")).json()["maskedFields"] == MASKED


async def test_an_empty_description_masked_is_still_named(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The serializer replaces every non-null field it masks, an empty one included."""
    await _store(session, description_md="")
    caller.use("aweber")
    body = (await client.get(f"/tickets/{CID_INCIDENT}")).json()
    assert body["descriptionMd"] == CID_MASK
    assert body["maskedFields"] == MASKED


async def test_context_sections_name_what_they_withhold(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("rkeller")
    [masked] = (await client.get(f"/tickets/{CID_INCIDENT}/context")).json()
    assert (masked["message"], masked["data"]) == (CID_MASK, {})
    assert masked["maskedFields"] == ["message", "data"]
    sections = (await client.get(f"/tickets/{INCIDENT}/context")).json()
    assert [s["maskedFields"] for s in sections] == [[], []]

    caller.use("skaufmann")
    [cleared] = (await client.get(f"/tickets/{CID_INCIDENT}/context")).json()
    assert cleared["message"] == "Recipient Example Muster"
    assert cleared["maskedFields"] == []
