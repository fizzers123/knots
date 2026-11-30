"""listPendingAccessReviews and reviewAccessSession over HTTP (VS-026 review M5)."""

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from .conftest import FILE_SERVER, INCIDENT, LAPTOP, Caller, outbox_count, outbox_since, session_row
from .helpers import connect, events_of


async def test_reviewer_lists_and_reviews_an_auto_approved_session(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    edr = (await connect(client, INCIDENT, LAPTOP)).json()
    assert edr["reviewRequired"] is True

    caller.use("pfrei")
    before = await outbox_count(session)
    pending = await client.get("/access-sessions/pending-reviews")
    assert pending.status_code == 200
    assert [s["id"] for s in pending.json()] == [edr["id"]]
    reads = [
        e for e in await outbox_since(session, before) if e.event_type == "access_session.read"
    ]
    assert [e.aggregate_id for e in reads] == [edr["id"]]

    reviewed = await client.post(f"/access-sessions/{edr['id']}/review")
    assert reviewed.status_code == 200
    assert reviewed.json()["reviewedBy"] == "pfrei"
    assert (await client.get("/access-sessions/pending-reviews")).json() == []
    kinds = [e.event_type for e in await events_of(session, edr["id"])]
    assert kinds.count("access_session.reviewed") == 1

    again = await client.post(f"/access-sessions/{edr['id']}/review")
    assert again.status_code == 409


async def test_requester_and_non_approvers_cannot_review(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    edr = (await connect(client, INCIDENT, LAPTOP)).json()

    for name in ("avogel", "bfrei", "aweber"):
        caller.use(name)
        assert (await client.get("/access-sessions/pending-reviews")).json() == []
        refused = await client.post(f"/access-sessions/{edr['id']}/review")
        assert refused.status_code == 404, name


async def test_review_needs_step_up(client: httpx.AsyncClient, caller: Caller) -> None:
    edr = (await connect(client, INCIDENT, LAPTOP)).json()

    caller.use("pfrei", step_up=False)
    refused = await client.post(f"/access-sessions/{edr['id']}/review")

    assert refused.status_code == 401


async def _pending_steps(client: httpx.AsyncClient, session_id: str) -> list[dict[str, object]]:
    response = await client.get("/approvals", params={"subjectType": "access_session"})
    assert response.status_code == 200
    items = [a for a in response.json()["items"] if a["subjectId"] == session_id]
    return sorted(items, key=lambda a: str(a["step"]))


async def test_decide_approval_activates_a_tier0_session_after_two_approvers(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    assert waiting["status"] == "waiting_for_approval"

    caller.use("pfrei")
    first, second = await _pending_steps(client, waiting["id"])
    early = await client.post(f"/approvals/{second['id']}/decision", json={"decision": "approve"})
    assert early.status_code == 409
    step1 = await client.post(f"/approvals/{first['id']}/decision", json={"decision": "approve"})
    assert step1.status_code == 200, step1.text
    assert (step1.json()["approverId"], step1.json()["decision"]) == ("pfrei", "approve")
    same = await client.post(f"/approvals/{second['id']}/decision", json={"decision": "approve"})
    assert same.status_code in {404, 409}

    caller.use("msteiner")
    step2 = await client.post(f"/approvals/{second['id']}/decision", json={"decision": "approve"})
    assert step2.status_code == 200, step2.text
    assert (await session_row(session, waiting["id"])).status.value == "active"


async def test_decide_approval_for_access_needs_an_approver_and_step_up(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    caller.use("pfrei")
    first, _ = await _pending_steps(client, waiting["id"])

    requester = "avogel"
    caller.use(requester)
    own = await client.post(f"/approvals/{first['id']}/decision", json={"decision": "approve"})
    caller.use("pfrei", step_up=False)
    no_step_up = await client.post(
        f"/approvals/{first['id']}/decision", json={"decision": "approve"}
    )

    assert own.status_code in {403, 404}
    assert no_step_up.status_code == 401
