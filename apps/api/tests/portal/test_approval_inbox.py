"""UX-0: the approvals inbox for request tickets (``listApprovalInbox``): exactly the steps
the caller may decide now, with the context to decide, and nothing they cannot read."""

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.common import Page
from vibesoar_contracts.inbox import ApprovalInboxItem

from .conftest import Caller
from .test_access_requests import FULL_CONFLICT, REQUEST
from .test_firewall_requests import REQUEST as FIREWALL
from .test_routed_approvals import APPROVE, _create


async def _inbox(client: httpx.AsyncClient) -> list[ApprovalInboxItem]:
    response = await client.get("/approvals/inbox")
    assert response.status_code == 200, response.text
    return Page[ApprovalInboxItem].model_validate(response.json()).items


async def test_the_line_manager_then_the_owner_get_their_step_with_context(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """The requester (and the person it is for) never decides, and step 2 waits for step
    1. A ticket step is decided with ``decideTicket``, so the item has no approval id."""
    ticket_id = await _create(client, caller, session)
    assert await _inbox(client) == []

    caller.use("nammann")
    assert await _inbox(client) == []

    caller.use("droth")
    [item] = await _inbox(client)
    assert (item.subject_type.value, item.subject_id, item.ticket_id) == (
        "ticket",
        ticket_id,
        ticket_id,
    )
    assert item.approval_id is None
    assert item.ticket_type.value == "access_request"
    assert item.title is not None
    assert (item.requested_by, item.requester_name) == ("jmeier", "Jana Meier")
    assert (item.requested_for_id, item.requested_for_name) == ("jmeier", "Jana Meier")
    assert item.entitlement is not None
    assert item.entitlement.id == REQUEST["entitlementId"]
    assert item.risk_class is not None
    assert item.risk_class.value == "high"
    assert (item.step, item.steps_total, item.rule.value) == (1, 2, "routed_access_request")
    assert [(s.label.value, s.status.value) for s in item.steps] == [
        ("line_manager", "pending"),
        ("service_owner", "pending"),
    ]
    assert [c.model_dump(mode="json", exclude_none=True) for c in item.sod_conflicts] == [
        FULL_CONFLICT
    ]
    decided = await client.post(f"/tickets/{ticket_id}/decision", json=APPROVE)
    assert decided.status_code == 200, decided.text
    assert await _inbox(client) == []

    caller.use("nammann")
    [second] = await _inbox(client)
    assert second.step == 2
    first = second.steps[0]
    assert (first.status.value, first.approver_id, first.approver_name) == (
        "approved",
        "droth",
        "Daniel Roth",
    )


async def test_nobody_else_sees_the_request_in_their_inbox(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    await _create(client, caller, session)
    for who in ("tmeyer", "pmuster", "lhofer", "rhuber", "rkeller", "admin1"):
        caller.use(who)
        assert await _inbox(client) == [], who


async def test_a_ticket_above_the_approvers_clearance_drops_out(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket_id = await _create(client, caller, session)
    await session.execute(text("SET LOCAL ROLE NONE"))
    await session.execute(
        text("UPDATE tickets SET classification = 'confidential' WHERE id = :i"), {"i": ticket_id}
    )
    await session.execute(text("SET LOCAL ROLE app_rw"))
    employee_held_at_internal_clearance = "droth"
    caller.use(employee_held_at_internal_clearance)
    assert await _inbox(client) == []


async def test_the_data_owner_sees_the_firewall_rule_to_approve(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("jmeier")
    created = await client.post("/portal/firewall-requests", json=FIREWALL)
    assert created.status_code == 201, created.text
    ticket_id = created.json()["ticketId"]
    await session.execute(text("SET LOCAL ROLE NONE"))
    await session.execute(
        text("UPDATE tickets SET state = 'waiting_for_approval' WHERE id = :i"), {"i": ticket_id}
    )
    await session.execute(text("SET LOCAL ROLE app_rw"))

    owner_of_the_destinations_service = "rhuber"
    caller.use(owner_of_the_destinations_service)
    [item] = await _inbox(client)
    assert item.ticket_id == ticket_id
    assert item.rule.value == "owner_then_team"
    assert [s.label.value for s in item.steps] == ["data_owner", "team_approver"]
    rule = item.firewall_rule
    assert rule is not None
    assert (rule.source_id, rule.destination_id) == (
        FIREWALL["sourceId"],
        FIREWALL["destinationId"],
    )
    assert (rule.service.value, rule.environment.value) == ("ssh", "TEST")
    assert rule.destination_name is not None
    assert item.entitlement is None
    assert item.requested_for_id is None
