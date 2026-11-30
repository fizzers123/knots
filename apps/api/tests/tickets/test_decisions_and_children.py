"""decideTicket (four-eyes, VS-011), child tickets and context sections."""

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.context import ContextSection
from vibesoar_contracts.enums import ApprovalDecision, Classification, Role
from vibesoar_db.models import Approval
from vibesoar_policy import CID_MASK

from .conftest import (
    CID_INCIDENT,
    FW_REQ,
    INCIDENT,
    Caller,
    make_principal,
    outbox_count,
    outbox_since,
)


async def _service_request(
    client: httpx.AsyncClient, caller: Caller, *, submit: bool = True
) -> str:
    """A service request filed by jmeier (one approval by any approver)."""
    caller.use("jmeier")
    body = {
        "type": "service_request",
        "title": "Shared mailbox for Treasury",
        "priority": "medium",
        "assignmentGroupId": "service-desk",
    }
    response = await client.post("/tickets", json=body)
    ticket_id = str(response.json()["id"])
    if submit:
        moved = await client.post(
            f"/tickets/{ticket_id}/transitions", json={"toState": "waiting_for_approval"}
        )
        assert moved.status_code == 200
    return ticket_id


async def test_approver_approves_service_request(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _service_request(client, caller)
    caller.use("pfrei")
    before = await outbox_count(session)
    response = await client.post(
        f"/tickets/{ticket_id}/decision", json={"decision": "approve", "noteMd": "Fine."}
    )
    assert response.status_code == 200
    assert response.json()["state"] == "approved"
    [event] = await outbox_since(session, before)
    assert event.event_type == "ticket.decided"
    assert event.payload["verb"] == "approved"
    assert event.payload["object"] == "approval step 1 of 1"
    assert (event.payload["fromState"], event.payload["toState"]) == (
        "waiting_for_approval",
        "approved",
    )
    [approval] = await session.scalars(select(Approval).where(Approval.subject_id == ticket_id))
    assert (approval.approver_id, approval.requested_by, approval.step) == ("pfrei", "jmeier", 1)
    assert approval.decision is ApprovalDecision.APPROVE
    assert approval.note == "Fine."


async def test_reject_ends_the_request(client: httpx.AsyncClient, caller: Caller) -> None:
    """Having decided a step keeps the approver involved (KN-003): they still read the
    request, and a second decision is a conflict, not a new approval."""
    ticket_id = await _service_request(client, caller)
    caller.use("pfrei")
    response = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "reject"})
    assert response.json()["state"] == "rejected"
    again = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    assert again.status_code == 409
    assert again.json()["details"]["reason"] == "not_waiting_for_approval"
    assert (await client.get(f"/tickets/{ticket_id}")).status_code == 200


async def test_decided_request_answers_409(client: httpx.AsyncClient, caller: Caller) -> None:
    """rhuber, the data owner, stays involved after deciding."""
    caller.use("rhuber")
    path = f"/tickets/{FW_REQ}/decision"
    assert (await client.post(path, json={"decision": "reject"})).json()["state"] == "rejected"
    again = await client.post(path, json={"decision": "approve"})
    assert again.status_code == 409
    assert again.json()["code"] == "conflict"
    assert again.json()["details"]["reason"] == "not_waiting_for_approval"


async def test_requester_cannot_decide_own_request(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """jmeier is an analyst; give the same person the approver role: still denied."""
    ticket_id = await _service_request(client, caller)
    caller.principal = make_principal("jmeier", Role.APPROVER, Role.ANALYST_L1)
    before = await outbox_count(session)
    response = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "self_approval"
    assert await outbox_count(session) == before


async def test_creator_cannot_decide(client: httpx.AsyncClient, caller: Caller) -> None:
    """The creator never approves, even when the requester is someone else (seeded)."""
    caller.principal = make_principal("jmeier", Role.APPROVER, groups=("network-security",))
    response = await client.post(f"/tickets/{FW_REQ}/decision", json={"decision": "approve"})
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "self_approval"


async def test_firewall_request_needs_data_owner_then_group_approver(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    """msteiner is the group approver, but step 1 belongs to the data owner, rhuber, the
    business owner from the provenance of rule #88. pfrei is an approver, but not of
    Network Security."""
    path = f"/tickets/{FW_REQ}/decision"
    caller.use("msteiner")
    early = await client.post(path, json={"decision": "approve"})
    assert early.status_code == 403
    assert early.json()["details"]["reason"] == "not_eligible_approver"

    caller.use("rhuber")
    first = await client.post(path, json={"decision": "approve"})
    assert first.status_code == 200
    assert first.json()["state"] == "waiting_for_approval"

    twice = await client.post(path, json={"decision": "approve"})
    assert twice.status_code == 403
    assert twice.json()["details"]["reason"] in {"same_approver_twice", "not_eligible_approver"}

    caller.use("pfrei")
    outsider = await client.post(path, json={"decision": "approve"})
    assert outsider.status_code == 403

    caller.use("msteiner")
    second = await client.post(path, json={"decision": "approve"})
    assert second.status_code == 200
    assert second.json()["state"] == "approved"


async def test_analyst_cannot_decide(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("lmeier")
    response = await client.post(f"/tickets/{FW_REQ}/decision", json={"decision": "approve"})
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "no_rule"


async def test_decision_needs_waiting_state(client: httpx.AsyncClient, caller: Caller) -> None:
    """An approver only reads tickets waiting for approval."""
    ticket_id = await _service_request(client, caller, submit=False)
    caller.use("pfrei")
    response = await client.post(f"/tickets/{ticket_id}/decision", json={"decision": "approve"})
    assert response.status_code == 404
    caller.use("aweber")
    assert (await client.get(f"/tickets/{ticket_id}")).json()["state"] == "open"


async def test_incident_is_not_approvable(client: httpx.AsyncClient, caller: Caller) -> None:
    """skaufmann has no decide rule at all; as an approver too, an incident is not
    approvable."""
    caller.use("skaufmann")
    response = await client.post(f"/tickets/{INCIDENT}/decision", json={"decision": "approve"})
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "no_rule"
    caller.principal = make_principal(
        "skaufmann",
        Role.INCIDENT_RESPONDER,
        Role.APPROVER,
        groups=("soc-l2",),
        clearance=Classification.CID,
    )
    response = await client.post(f"/tickets/{INCIDENT}/decision", json={"decision": "approve"})
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "not_approvable"


async def test_long_note_is_rejected(client: httpx.AsyncClient, caller: Caller) -> None:
    ticket_id = await _service_request(client, caller)
    caller.use("pfrei")
    body = {"decision": "approve", "noteMd": "x" * 2001}
    response = await client.post(f"/tickets/{ticket_id}/decision", json=body)
    assert response.status_code == 422


async def test_child_task_for_another_group(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The child inherits the parent's classification."""
    before = await outbox_count(session)
    body = {
        "type": "firewall_change",
        "title": "Narrow rule #88 to Finance clients",
        "priority": "high",
        "assignmentGroupId": "network-security",
    }
    response = await client.post(f"/tickets/{INCIDENT}/children", json=body)
    assert response.status_code == 201
    child = response.json()
    assert child["id"].startswith("FW-CHG-")
    assert child["parentId"] == INCIDENT
    assert child["classification"] == "confidential"
    assert child["state"] == "open"
    [event] = await outbox_since(session, before)
    assert (event.event_type, event.aggregate_id) == ("ticket.created", child["id"])
    assert event.payload["parentId"] == INCIDENT

    children = (await client.get(f"/tickets/{INCIDENT}/children")).json()
    assert [c["id"] for c in children] == [child["id"]]


async def test_child_with_other_parent_id_is_rejected(client: httpx.AsyncClient) -> None:
    body = {
        "type": "problem",
        "title": "Root cause",
        "priority": "low",
        "assignmentGroupId": "soc-l2",
        "parentId": FW_REQ,
    }
    response = await client.post(f"/tickets/{INCIDENT}/children", json=body)
    assert response.status_code == 422


async def test_children_of_hidden_parent(client: httpx.AsyncClient, caller: Caller) -> None:
    """aweber reads the parent, but does not work it: no child."""
    caller.use("lmeier")
    assert (await client.get(f"/tickets/{INCIDENT}/children")).status_code == 404
    body = {"type": "problem", "title": "x", "priority": "low", "assignmentGroupId": "soc-l2"}
    assert (await client.post(f"/tickets/{INCIDENT}/children", json=body)).status_code == 404
    caller.use("aweber")
    assert (await client.post(f"/tickets/{INCIDENT}/children", json=body)).status_code == 403


async def test_context_sections_in_order(client: httpx.AsyncClient) -> None:
    response = await client.get(f"/tickets/{INCIDENT}/context")
    assert response.status_code == 200
    sections = [ContextSection.model_validate(s) for s in response.json()]
    assert [s.kind.value for s in sections] == ["endpoint", "network"]
    assert sections[0].data == {"isolated": True}
    assert sections[1].status.value == "degraded"


async def test_context_of_cid_ticket_is_masked_without_need_to_know(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("aweber")
    before = await outbox_count(session)
    [masked] = (await client.get(f"/tickets/{CID_INCIDENT}/context")).json()
    assert masked["data"] == {}
    assert masked["message"] == CID_MASK
    [read] = await outbox_since(session, before)
    assert read.event_type == "ticket.read"

    caller.use("skaufmann")
    [clear] = (await client.get(f"/tickets/{CID_INCIDENT}/context")).json()
    assert clear["data"] == {"recipient": "muster@client.example"}


async def test_context_of_hidden_ticket(client: httpx.AsyncClient, caller: Caller) -> None:
    """lmeier is not in the CID ticket's group: not even a masked read. rkeller is in its
    group: a masked read (bug 5), so the context is masked."""
    caller.use("lmeier")
    assert (await client.get(f"/tickets/{CID_INCIDENT}/context")).status_code == 404
    caller.use("rkeller")
    [masked] = (await client.get(f"/tickets/{CID_INCIDENT}/context")).json()
    assert (masked["data"], masked["message"]) == ({}, CID_MASK)
