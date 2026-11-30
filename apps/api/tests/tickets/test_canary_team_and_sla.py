"""Security review LR-5 and LR-13.

- LR-5: nobody files or moves a work item into the system team ``knots-canary`` (it is
  never a queue, so the item would vanish). 422 ``system_team``.
- LR-13: a work item tagged ``testing`` never gets SLA clocks, whichever path plans them
  (a priority change, a team change, a reopen).
"""

import httpx
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.content_tests import CANARY_TEAM_ID
from vibesoar_contracts.enums import Classification, Priority, TicketType
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_db.models import Ticket, TicketSlaClock, TicketTag
from vibesoar_db.rls import SYSTEM_SCOPE_SQL

from .conftest import INCIDENT, NOW, Caller, outbox_count

REHEARSAL = "SEC-INC-60001"
"""An operator rehearsal in SOC L2, tagged ``testing`` by KNOTS."""

DROP_SYSTEM_SCOPE = text("SELECT set_config('vibesoar.system_scope', '', true)")


async def _rehearsal(session: AsyncSession, state: str = "in_progress") -> None:
    """A ``testing`` item as KNOTS leaves it: tagged in system scope, no SLA policy."""
    await session.execute(SYSTEM_SCOPE_SQL)
    try:
        session.add(
            Ticket(
                id=REHEARSAL,
                type=TicketType.INCIDENT,
                title="Operator rehearsal",
                state=state,
                priority=Priority.HIGH,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id="soc-l2",
                assignee_id="rkeller",
                created_at=NOW,
            )
        )
        await session.flush()
        session.add(TicketTag(ticket_id=REHEARSAL, tag_id=TESTING_TAG))
        await session.flush()
    finally:
        await session.execute(DROP_SYSTEM_SCOPE)


async def _clocks(session: AsyncSession, ticket_id: str) -> int:
    await session.execute(SYSTEM_SCOPE_SQL)
    try:
        count = await session.scalar(
            select(func.count())
            .select_from(TicketSlaClock)
            .where(TicketSlaClock.ticket_id == ticket_id)
        )
    finally:
        await session.execute(DROP_SYSTEM_SCOPE)
    return int(count or 0)


async def test_lr5_an_analyst_cannot_move_a_real_incident_into_knots_canary(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The reviewer's PoC: as R. Keller the assignment returned 200 and the incident left
    the soc-l2 queue for a team that no queue shows."""
    before = await outbox_count(session)
    response = await client.post(
        f"/tickets/{INCIDENT}/assignment", json={"assignmentGroupId": CANARY_TEAM_ID}
    )
    assert response.status_code == 422
    assert response.json()["details"] == {
        "field": "assignmentGroupId",
        "reason": "system_team",
    }
    assert await outbox_count(session) == before
    ticket = (await client.get(f"/tickets/{INCIDENT}")).json()
    assert ticket["assignmentGroupId"] == "soc-l2"


async def test_lr5_nobody_files_a_work_item_into_knots_canary(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    body = {
        "type": "incident",
        "title": "Quiet incident",
        "priority": "high",
        "classification": "confidential",
        "assignmentGroupId": CANARY_TEAM_ID,
    }
    for who in ("rkeller", "skaufmann", "tadmin"):
        caller.use(who)
        before = await outbox_count(session)
        response = await client.post("/tickets", json=body)
        assert response.status_code in (403, 422), who
        if response.status_code == 422:
            assert response.json()["details"]["reason"] == "system_team"
        assert await outbox_count(session) == before


async def test_lr5_moving_to_a_real_team_still_works(client: httpx.AsyncClient) -> None:
    response = await client.post(
        f"/tickets/{INCIDENT}/assignment", json={"assignmentGroupId": "network-security"}
    )
    assert response.status_code == 200
    assert response.json()["assignmentGroupId"] == "network-security"


async def test_lr13_a_priority_change_gives_a_testing_item_no_sla_clocks(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The reviewer's PoC: PATCH priority=critical planned clocks on the testing item."""
    await _rehearsal(session)
    response = await client.patch(f"/tickets/{REHEARSAL}", json={"priority": "critical"})
    assert response.status_code == 200
    assert response.json()["priority"] == "critical"
    assert response.json()["slaPolicyId"] is None
    assert await _clocks(session, REHEARSAL) == 0


async def test_a_priority_change_still_replans_a_real_item(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    response = await client.patch(f"/tickets/{INCIDENT}", json={"priority": "critical"})
    assert response.status_code == 200
    assert response.json()["slaPolicyId"] == "incident-critical"
    assert await _clocks(session, INCIDENT) > 0


async def test_a_team_change_and_a_reopen_give_a_testing_item_no_sla_clocks(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await _rehearsal(session, state="resolved")
    reopened = await client.post(
        f"/tickets/{REHEARSAL}/transitions", json={"toState": "in_progress"}
    )
    assert reopened.status_code == 200
    moved = await client.post(
        f"/tickets/{REHEARSAL}/assignment", json={"assignmentGroupId": "network-security"}
    )
    assert moved.status_code == 200
    assert await _clocks(session, REHEARSAL) == 0
