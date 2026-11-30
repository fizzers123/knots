"""End to end: the routed approvals of a portal access request (line manager, then
owner), and what the requester sees through the ticket and activity routes."""

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.consumer import process_pending
from vibesoar_db.models import Approval

from .conftest import Caller, assess
from .test_access_requests import FULL_CONFLICT, REQUEST

APPROVE = {"decision": "approve", "noteMd": "Fine for month-end."}


async def _create(client: httpx.AsyncClient, caller: Caller, session: AsyncSession) -> str:
    """The request, with its SoD assessment decided as the worker does within seconds
    of the submission (approvers may not decide before, ``sod_assessment_pending``)."""
    caller.use("jmeier")
    response = await client.post("/portal/access-requests", json=REQUEST)
    assert response.status_code == 201, response.text
    assert await assess(session) == 1
    return str(response.json()["ticketId"])


async def _decide(client: httpx.AsyncClient, caller: Caller, who: str, ticket_id: str) -> int:
    caller.use(who)
    response = await client.post(f"/tickets/{ticket_id}/decision", json=APPROVE)
    return response.status_code


async def test_line_manager_then_owner_approve_and_nobody_else_can(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The pending approval rows are filled, not duplicated, and the approved role then
    counts as held for the next conflict check."""
    ticket_id = await _create(client, caller, session)
    out_of_order_unassigned_or_a_party_to_the_request = ("nammann", "rhuber", "jmeier", "tmeyer")
    for who in out_of_order_unassigned_or_a_party_to_the_request:
        assert await _decide(client, caller, who, ticket_id) in {403, 404}, who
    assert await _decide(client, caller, "droth", ticket_id) == 200
    caller.use("jmeier")
    assert (await client.get(f"/portal/requests/{ticket_id}")).json()["state"] == (
        "waiting_for_approval"
    )
    anyone_but_the_owner_at_step_2 = ("droth", "rhuber", "jmeier")
    for who in anyone_but_the_owner_at_step_2:
        assert await _decide(client, caller, who, ticket_id) in {403, 404}, who
    assert await _decide(client, caller, "nammann", ticket_id) == 200
    caller.use("jmeier")
    assert (await client.get(f"/portal/requests/{ticket_id}")).json()["state"] == "approved"

    rows = list(
        await session.scalars(
            select(Approval).where(Approval.subject_id == ticket_id).order_by(Approval.step)
        )
    )
    assert [(r.step, r.assigned_to, r.approver_id, r.decision) for r in rows] == [
        (1, "droth", "droth", "approve"),
        (2, "nammann", "nammann", "approve"),
    ]

    caller.use("jmeier")
    entry = await client.post(
        "/portal/access-requests", json=REQUEST | {"entitlementId": "payments-entry"}
    )
    assert entry.status_code == 201, entry.text
    await assess(session)
    entry_view = await client.get(f"/portal/requests/{entry.json()['ticketId']}")
    conflicts = {c["conflictsWith"]: c for c in entry_view.json()["sodConflicts"]}
    assert conflicts["payments-release"]["heldSince"] == REQUEST["startsAt"]


async def test_a_rejection_by_the_line_manager_ends_the_request(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _create(client, caller, session)
    caller.use("droth")
    rejected = await client.post(
        f"/tickets/{ticket_id}/decision", json={"decision": "reject", "noteMd": "Not needed."}
    )
    assert rejected.status_code == 200, rejected.text
    assert await _decide(client, caller, "nammann", ticket_id) in {403, 404, 409}
    caller.use("jmeier")
    assert (await client.get(f"/portal/requests/{ticket_id}")).json()["state"] == "rejected"


async def test_the_requester_reads_only_the_requester_view(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The full view (IAM) sees both comments, and the line manager reads the request view
    too. Somebody not named on the request reads nothing."""
    ticket_id = await _create(client, caller, session)
    caller.use("lhofer")
    internal = await client.post(
        f"/tickets/{ticket_id}/comments", json={"textMd": "Internal: check the cost centre."}
    )
    reply = await client.post(
        f"/tickets/{ticket_id}/comments",
        json={"textMd": "We are on it.", "visibility": "requester"},
    )
    assert {internal.status_code, reply.status_code} == {201}, internal.text
    await process_pending(session, limit=1000)

    caller.use("jmeier")
    ticket = await client.get(f"/tickets/{ticket_id}")
    assert ticket.status_code == 200, ticket.text
    body = ticket.json()
    assert body["state"] == "waiting_for_approval"
    for hidden in ("assigneeId", "slaPolicyId", "source", "parentId"):
        assert body.get(hidden) is None, hidden
    assert body.get("sla") in (None, [])
    activity = await client.get(f"/tickets/{ticket_id}/activity")
    assert activity.status_code == 200, activity.text
    texts = [e["textMd"] for e in activity.json()["items"]]
    assert "We are on it." in texts
    assert "Internal: check the cost centre." not in texts
    comments = [e for e in activity.json()["items"] if e["kind"] == "comment"]
    assert [e["textMd"] for e in comments] == ["We are on it."]

    caller.use("lhofer")
    full = [
        e["textMd"] for e in (await client.get(f"/tickets/{ticket_id}/activity")).json()["items"]
    ]
    assert "Internal: check the cost centre." in full
    caller.use("droth")
    assert (await client.get(f"/tickets/{ticket_id}")).json()["source"] is None
    view = await client.get(f"/portal/requests/{ticket_id}")
    assert view.json()["sodConflicts"] == [FULL_CONFLICT]
    caller.use("pmuster")
    assert (await client.get(f"/tickets/{ticket_id}")).status_code == 404
    assert (await client.get(f"/tickets/{ticket_id}/activity")).status_code == 404
