"""LV-013 acceptance: no ``testing`` item appears in an analyst queue. Canary items belong
to the system team ``knots-canary``, which is never a queue, and have no assignee,
requester or watcher, so no personal queue lists them either."""

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.content_tests import CANARY_TEAM_ID
from vibesoar_contracts.enums import Classification, Priority, TicketType
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope

from .conftest import NOW, Caller

CANARY_ITEM = "SEC-INC-90002"


async def add_canary_item(session: AsyncSession) -> None:
    """What detection writes for a canary signal (system scope, tagged ``testing``)."""
    await apply_system_scope(session)
    session.add(
        db.Ticket(
            id=CANARY_ITEM,
            type=TicketType.INCIDENT,
            title="KNOTS canary: synthetic credential theft",
            state="new",
            priority=Priority.HIGH,
            classification=Classification.CONFIDENTIAL,
            assignment_group_id=CANARY_TEAM_ID,
            created_at=NOW,
        )
    )
    await session.flush()
    session.add(db.TicketTag(ticket_id=CANARY_ITEM, tag_id=TESTING_TAG))
    await session.flush()
    await session.execute(
        text(
            "SELECT set_config('vibesoar.system_scope', '', true), "
            "set_config('vibesoar.max_classification', '', true)"
        )
    )


async def test_no_canary_item_in_any_queue(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    await add_canary_item(session)
    for name in ("aweber", "pfrei", "lmeier"):
        caller.use(name)
        response = await client.get("/queues")
        assert response.status_code == 200, response.text
        queues = [q["id"] for q in response.json()]
        assert queues, name
        assert CANARY_TEAM_ID not in queues
        for queue_id in queues:
            listed = await client.get(f"/queues/{queue_id}/tickets", params={"status": "all"})
            assert listed.status_code == 200, listed.text
            assert CANARY_ITEM not in {t["id"] for t in listed.json()["items"]}
        hidden = await client.get(f"/queues/{CANARY_TEAM_ID}/tickets")
        assert hidden.status_code == 404
