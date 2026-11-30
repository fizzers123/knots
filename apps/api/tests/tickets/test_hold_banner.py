"""AN-024 (ADR 0029 IR7): the hold banner. A held ticket's readers see that a legal hold
holds it (id, since, a release waiting), never Legal's reference or reason; a released
hold shows no banner; the requester view never shows one."""

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.tickets.service import REQUESTER_HIDDEN

from .conftest import INCIDENT

REASON = "Litigation expected over the client list copied to USB in October."


async def _hold(session: AsyncSession, status: str = "active") -> str:
    await session.execute(text("RESET ROLE"))
    hold = await session.scalar(
        text(
            "INSERT INTO legal_holds (legal_reference, reason, ordered_by) "
            "VALUES ('LH-2026-019', :reason, 'pfrei') RETURNING id"
        ),
        {"reason": REASON},
    )
    assert isinstance(hold, str)
    await session.execute(
        text(
            "INSERT INTO legal_hold_objects (hold_id, object_kind, object_id, ticket_id) "
            "VALUES (:h, 'ticket', :t, :t)"
        ),
        {"h": hold, "t": INCIDENT},
    )
    if status != "active":
        await session.execute(
            text("UPDATE legal_holds SET status = 'release_requested' WHERE id = :h"),
            {"h": hold},
        )
    await session.execute(text("SET LOCAL ROLE app_rw"))
    return hold


async def test_a_held_tickets_readers_see_the_banner(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await client.get(f"/tickets/{INCIDENT}")
    assert before.json()["legalHolds"] == []
    first = await _hold(session)
    second = await _hold(session, "release_requested")
    response = await client.get(f"/tickets/{INCIDENT}")
    assert response.status_code == 200, response.text
    banner = response.json()["legalHolds"]
    assert [(b["id"], b["releaseRequested"]) for b in banner] == [(first, False), (second, True)]
    assert all(set(b) == {"id", "since", "releaseRequested"} for b in banner)
    assert REASON not in response.text
    assert "LH-2026-019" not in response.text
    listed = await client.get("/tickets", params={"limit": 200})
    [item] = [t for t in listed.json()["items"] if t["id"] == INCIDENT]
    assert [b["id"] for b in item["legalHolds"]] == [first, second]


def test_the_requester_view_never_shows_the_banner() -> None:
    assert "legalHolds" in REQUESTER_HIDDEN
