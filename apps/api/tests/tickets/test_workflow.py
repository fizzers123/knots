"""updateTicket, transitionTicket, assignTicket: policy, workflow and SLA effects."""

from datetime import UTC, datetime

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.tickets import InvalidTransitionDetails, Ticket

from .conftest import CID_INCIDENT, FW_REQ, INCIDENT, Caller, outbox_count, outbox_since


async def _new(client: httpx.AsyncClient, **fields: str) -> Ticket:
    body = {
        "type": "incident",
        "title": "Beaconing to 203.0.113.47",
        "priority": "high",
        "classification": "confidential",
        "assignmentGroupId": "soc-l2",
        **fields,
    }
    response = await client.post("/tickets", json=body)
    assert response.status_code == 201, response.text
    return Ticket.model_validate(response.json())


async def test_requests_run_as_non_owner_app_rw(session: AsyncSession) -> None:
    assert await session.scalar(text("SELECT current_user")) == "app_rw"


async def test_update_changes_fields_and_emits_one_event(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    response = await client.patch(
        f"/tickets/{INCIDENT}", json={"title": "Stealer on LAPTOP-ZH-0412", "priority": "critical"}
    )
    assert response.status_code == 200
    assert response.json()["title"] == "Stealer on LAPTOP-ZH-0412"
    assert response.json()["updatedAt"] is not None
    [event] = await outbox_since(session, before)
    assert event.event_type == "ticket.updated"
    assert event.payload["fields"] == ["title", "priority"]
    assert event.payload["priority"] == "critical"
    assert "Stealer" not in str(event.payload)


async def test_update_without_change_emits_nothing(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    assert (await client.patch(f"/tickets/{INCIDENT}", json={})).status_code == 200
    same = {"priority": "high", "classification": "confidential"}
    assert (await client.patch(f"/tickets/{INCIDENT}", json=same)).status_code == 200
    assert await outbox_count(session) == before


async def test_update_out_of_scope_is_forbidden(client: httpx.AsyncClient, caller: Caller) -> None:
    """aweber reads every queue but never writes; lmeier, of another group, cannot even see
    it."""
    caller.use("aweber")
    response = await client.patch(f"/tickets/{INCIDENT}", json={"title": "x"})
    assert response.status_code == 403
    caller.use("lmeier")
    response = await client.patch(f"/tickets/{FW_REQ}", json={"title": "Changed"})
    assert response.status_code == 200
    assert (await client.patch(f"/tickets/{INCIDENT}", json={"title": "x"})).status_code == 404


async def test_update_rejects_state_field(client: httpx.AsyncClient) -> None:
    response = await client.patch(f"/tickets/{INCIDENT}", json={"state": "resolved"})
    assert response.status_code == 422


async def test_priority_change_switches_sla_policy(client: httpx.AsyncClient) -> None:
    ticket = await _new(client)
    assert ticket.sla_policy_id == "incident-high"
    response = await client.patch(f"/tickets/{ticket.id}", json={"priority": "critical"})
    updated = Ticket.model_validate(response.json())
    assert updated.sla_policy_id == "incident-critical"
    due = {c.name: c.due_at for c in updated.sla}
    assert due == {
        "containment": datetime(2026, 10, 30, 9, 30, tzinfo=UTC),
        "resolution": datetime(2026, 10, 31, 9, 0, tzinfo=UTC),
    }


async def test_classification_upgrade_is_allowed(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("skaufmann")
    before = await outbox_count(session)
    response = await client.patch(f"/tickets/{INCIDENT}", json={"classification": "cid"})
    assert response.status_code == 200
    assert response.json()["classification"] == "cid"
    [event] = await outbox_since(session, before)
    assert event.payload["fields"] == ["classification"]
    assert event.payload["previousClassification"] == "confidential"


async def test_classification_upgrade_above_clearance_is_forbidden(
    client: httpx.AsyncClient,
) -> None:
    response = await client.patch(f"/tickets/{INCIDENT}", json={"classification": "cid"})
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "classification"


async def test_classification_downgrade_needs_approval(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("skaufmann")
    before = await outbox_count(session)
    response = await client.patch(f"/tickets/{CID_INCIDENT}", json={"classification": "internal"})
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "not_approved"
    assert await outbox_count(session) == before
    still = (await client.get(f"/tickets/{CID_INCIDENT}")).json()
    assert still["classification"] == "cid"


async def test_valid_transition_moves_state_and_stops_sla(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await _new(client)
    caller.now = datetime(2026, 10, 30, 9, 20, tzinfo=UTC)
    before = await outbox_count(session)
    moved = await client.post(f"/tickets/{ticket.id}/transitions", json={"toState": "in_progress"})
    assert moved.status_code == 200
    assert moved.json()["state"] == "in_progress"
    [event] = await outbox_since(session, before)
    assert event.event_type == "ticket.transitioned"
    assert (event.payload["fromState"], event.payload["toState"]) == ("new", "in_progress")
    assert event.payload["slaMet"] == ["analyst-review"]

    thirty_minutes_after_containment_due = datetime(2026, 10, 30, 10, 30, tzinfo=UTC)
    caller.now = thirty_minutes_after_containment_due
    contained = await client.post(
        f"/tickets/{ticket.id}/transitions",
        json={"toState": "contained", "noteMd": "Device isolated via Defender."},
    )
    clocks = {c.name: c for c in Ticket.model_validate(contained.json()).sla}
    assert clocks["containment"].met_at == caller.now
    assert clocks["containment"].breached is True
    assert clocks["analyst-review"].breached is False
    assert clocks["resolution"].met_at is None


@pytest.mark.parametrize(
    ("target", "allowed"),
    [
        ("resolved", ["eradication"]),
        ("new", ["eradication"]),
        ("contained", ["eradication"]),
    ],
)
async def test_invalid_transition_returns_409_with_allowed_states(
    client: httpx.AsyncClient, session: AsyncSession, target: str, allowed: list[str]
) -> None:
    before = await outbox_count(session)
    response = await client.post(f"/tickets/{INCIDENT}/transitions", json={"toState": target})
    assert response.status_code == 409
    body = response.json()
    assert body["code"] == "invalid_transition"
    details = InvalidTransitionDetails.model_validate(body["details"])
    assert details.from_state == "contained"
    assert details.to_state == target
    assert details.allowed_next_states == allowed
    assert await outbox_count(session) == before


async def test_unknown_state_is_an_invalid_transition(client: httpx.AsyncClient) -> None:
    response = await client.post(f"/tickets/{INCIDENT}/transitions", json={"toState": "teleported"})
    assert response.status_code == 409
    assert response.json()["details"]["allowedNextStates"] == ["eradication"]


async def test_approval_states_cannot_be_reached_by_transition(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("lmeier")
    for target in ("approved", "rejected"):
        response = await client.post(f"/tickets/{FW_REQ}/transitions", json={"toState": target})
        assert response.status_code == 409, target
        assert response.json()["details"]["allowedNextStates"] == []


async def test_leaver_needs_no_approval(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("jmeier")
    body = {
        "type": "leaver",
        "title": "Leaver: account removal",
        "priority": "medium",
        "assignmentGroupId": "service-desk",
    }
    ticket_id = (await client.post("/tickets", json=body)).json()["id"]
    assert ticket_id.startswith("ACC-LVR-")
    path = f"/tickets/{ticket_id}/transitions"
    assert (await client.post(path, json={"toState": "waiting_for_approval"})).status_code == 200
    response = await client.post(path, json={"toState": "approved"})
    assert response.status_code == 200
    rejected = await client.post(path, json={"toState": "rejected"})
    assert rejected.status_code == 409


async def test_transition_out_of_scope(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("aweber")
    response = await client.post(
        f"/tickets/{INCIDENT}/transitions", json={"toState": "eradication"}
    )
    assert response.status_code == 403
    caller.use("lmeier")
    response = await client.post(
        f"/tickets/{INCIDENT}/transitions", json={"toState": "eradication"}
    )
    assert response.status_code == 404


async def test_note_on_cid_ticket_travels_as_hash_only(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("skaufmann")
    before = await outbox_count(session)
    note = "Called client Example Muster."
    response = await client.post(
        f"/tickets/{CID_INCIDENT}/transitions", json={"toState": "resolved", "noteMd": note}
    )
    assert response.status_code == 200
    [event] = await outbox_since(session, before)
    assert "noteMd" not in event.payload
    assert "Muster" not in str(event.payload)
    assert len(str(event.payload["noteSha256"])) == 64


async def test_assign_to_member(client: httpx.AsyncClient, session: AsyncSession) -> None:
    before = await outbox_count(session)
    response = await client.post(
        f"/tickets/{INCIDENT}/assignment", json={"assigneeId": "skaufmann"}
    )
    assert response.status_code == 200
    assert response.json()["assigneeId"] == "skaufmann"
    [event] = await outbox_since(session, before)
    assert event.event_type == "ticket.assigned"
    assert event.payload["assigneeId"] == "skaufmann"
    assert event.payload["previousAssigneeId"] == "rkeller"
    assert "verb" not in event.payload


async def test_assign_same_assignee_emits_nothing(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    response = await client.post(f"/tickets/{INCIDENT}/assignment", json={"assigneeId": "rkeller"})
    assert response.status_code == 200
    assert await outbox_count(session) == before


async def test_assign_non_member_is_rejected(client: httpx.AsyncClient) -> None:
    for assignee in ("lmeier", "former"):
        response = await client.post(
            f"/tickets/{INCIDENT}/assignment", json={"assigneeId": assignee}
        )
        assert response.status_code == 422, assignee


async def test_reassign_to_other_group_clears_assignee(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    before = await outbox_count(session)
    response = await client.post(
        f"/tickets/{INCIDENT}/assignment", json={"assignmentGroupId": "network-security"}
    )
    assert response.status_code == 200
    assert response.json()["assignmentGroupId"] == "network-security"
    assert response.json()["assigneeId"] is None
    [event] = await outbox_since(session, before)
    assert (event.payload["verb"], event.payload["object"]) == (
        "moved this ticket to",
        "Network Security",
    )


async def test_reassign_with_assignee_in_new_group(client: httpx.AsyncClient) -> None:
    response = await client.post(
        f"/tickets/{INCIDENT}/assignment",
        json={"assignmentGroupId": "network-security", "assigneeId": "lmeier"},
    )
    assert response.json()["assigneeId"] == "lmeier"


async def test_assign_validation_and_scope(client: httpx.AsyncClient, caller: Caller) -> None:
    empty = await client.post(f"/tickets/{INCIDENT}/assignment", json={})
    assert empty.status_code == 422
    unknown = await client.post(
        f"/tickets/{INCIDENT}/assignment", json={"assignmentGroupId": "x-y"}
    )
    assert unknown.status_code == 422
    caller.use("pfrei")
    forbidden = await client.post(f"/tickets/{FW_REQ}/assignment", json={"assigneeId": "lmeier"})
    assert forbidden.status_code == 403
