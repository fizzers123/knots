"""AN-046: a breach never leaves its controller's DPO team (``assignTicket``, the only
path that moves an existing ticket to another group): 409 ``breach_team_fixed`` for a move,
whoever asks, and nothing changes; assigning a person within the team still works."""

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import Ticket

from . import helpers as h
from .conftest import Caller, outbox_count


async def _group(session: AsyncSession, ticket: str) -> str | None:
    return await session.scalar(select(Ticket.assignment_group_id).where(Ticket.id == ticket))


@pytest.mark.parametrize(
    "body",
    [
        {"assignmentGroupId": "dpo-eu"},
        {"assignmentGroupId": "dpo-eu", "assigneeId": "dpo-eu-1"},
        {"assignmentGroupId": "soc-l2"},
        {"assignmentGroupId": "soc-l2", "assigneeId": "rkeller"},
    ],
)
async def test_the_dpo_team_cannot_move_its_breach(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, body: dict[str, str]
) -> None:
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    before = await outbox_count(session)
    moved = await client.post(f"/tickets/{ticket}/assignment", json=body)
    assert moved.status_code == 409, moved.text
    assert moved.json()["details"]["reason"] == "breach_team_fixed"
    assert await _group(session, ticket) == "dpo-ch"
    assert await outbox_count(session) == before


@pytest.mark.parametrize("name", ["rkeller", "aweber", "tadmin", "sbrunner", "dpo-eu-1"])
async def test_nobody_else_moves_a_breach(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, name: str
) -> None:
    """The opener, the auditor, the platform admin, a general approver and the other DPO
    team: refused (403, 404 or the 409), and the breach stays in its team."""
    ticket = await h.create(client, caller)
    caller.use(name)
    before = await outbox_count(session)
    moved = await client.post(f"/tickets/{ticket}/assignment", json={"assignmentGroupId": "soc-l2"})
    assert moved.status_code in {403, 404, 409}, (name, moved.text)
    assert await _group(session, ticket) == "dpo-ch"
    assert await outbox_count(session) == before


async def test_assigning_within_the_team_still_works(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await h.create(client, caller)
    await h.assign(client, caller, ticket, "dpo-ch-1")
    caller.use("dpo-ch-1")
    same = await client.post(
        f"/tickets/{ticket}/assignment",
        json={"assignmentGroupId": "dpo-ch", "assigneeId": "dpo-ch-2"},
    )
    assert same.status_code == 200, same.text
    assert await _group(session, ticket) == "dpo-ch"
