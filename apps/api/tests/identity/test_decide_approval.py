"""decideApproval routes runs of the identity module to identity.decide_run()."""

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.models import OutboxEvent

from .conftest import INCIDENT, JANA, Caller, Deferred, outbox_count, outbox_since

ADVISORY = "gg-zh-client-advisory"


async def test_identity_run_is_decided_through_the_approvals_inbox(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    caller.use("avogel")
    response = await client.post(
        "/identity/temporary-removals",
        json={
            "ticketId": INCIDENT,
            "userId": JANA,
            "groupIds": [ADVISORY],
            "reason": "Credentials stolen; keep client data out of reach until contained",
        },
    )
    assert response.status_code == 202, response.text
    [run] = response.json()["runs"]
    run_id = run["run"]["id"]

    caller.use("skaufmann")
    pending = (await client.get("/approvals", params={"subjectType": "action_run"})).json()
    [approval] = [a for a in pending["items"] if a["subjectId"] == run_id]
    caller.use("avogel")
    own = await client.post(f"/approvals/{approval['id']}/decision", json={"decision": "approve"})
    assert own.status_code == 403

    caller.use("skaufmann")
    before = await outbox_count(session)
    decided = await client.post(
        f"/approvals/{approval['id']}/decision", json={"decision": "approve"}
    )

    assert decided.status_code == 200, decided.text
    assert (decided.json()["approverId"], decided.json()["decision"]) == ("skaufmann", "approve")
    assert [str(r) for r in deferred.run_ids] == [run_id]
    kinds = [e.event_type for e in await outbox_since(session, before)]
    assert kinds == ["identity.action_run_decided"]
    assert (
        await session.scalar(
            select(OutboxEvent).where(OutboxEvent.event_type == "action_run.approved")
        )
        is None
    )
