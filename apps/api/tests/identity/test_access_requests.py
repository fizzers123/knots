"""Access requests: approved by the group owner (four-eyes), provisioned via connector runs."""

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import ActionRunStatus, EdgeKind
from vibesoar_db.models import ActionRun, Edge, Provenance, Ticket

from .conftest import JANA, Caller, Deferred, create_ticket, finish_runs, run_reconciler

FINANCE = "gg-zh-finance"


async def _submit(
    client: httpx.AsyncClient,
    caller: Caller,
    *,
    group: str = FINANCE,
    user: str = JANA,
    who: str = "rkeller",
    ticket_id: str | None = None,
) -> tuple[str, httpx.Response]:
    ticket = ticket_id or await create_ticket(client, caller, who, "access_request")
    caller.use(who)
    response = await client.post(
        "/identity/access-requests",
        json={
            "ticketId": ticket,
            "userId": user,
            "groupId": group,
            "reason": "Month-end closing support",
        },
    )
    return ticket, response


async def _state(session: AsyncSession, ticket_id: str) -> str:
    return str(await session.scalar(select(Ticket.state).where(Ticket.id == ticket_id)))


async def test_request_is_approved_by_owner_then_approver_and_provisioned(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    """Four-eyes through the ticketing core: the requester may not decide, and step 1
    belongs to the group owner. Nothing runs before the second approval."""
    ticket, response = await _submit(client, caller)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["state"] == "requested"
    assert body["provenance"]["requestTicketId"] == ticket
    assert body["provenance"]["businessOwnerId"] == "msteiner"
    assert body["provenance"]["reason"] == "Month-end closing support"
    assert await _state(session, ticket) == "waiting_for_approval"

    caller.use("rkeller")
    denied = await client.post(f"/tickets/{ticket}/decision", json={"decision": "approve"})
    assert denied.status_code == 403
    caller.use("pfrei")
    wrong_step = await client.post(f"/tickets/{ticket}/decision", json={"decision": "approve"})
    assert wrong_step.status_code == 403
    caller.use("msteiner")
    assert (
        await client.post(f"/tickets/{ticket}/decision", json={"decision": "approve"})
    ).status_code == 200
    await run_reconciler(session, deferred)
    assert deferred.run_ids == []
    caller.use("pfrei")
    assert (
        await client.post(f"/tickets/{ticket}/decision", json={"decision": "approve"})
    ).status_code == 200

    await run_reconciler(session, deferred)
    [run_id] = deferred.run_ids
    run = await session.scalar(select(ActionRun).where(ActionRun.id == run_id))
    assert run is not None
    assert run.action_id == "directory.add_group_member"
    assert run.status is ActionRunStatus.QUEUED
    assert (run.requested_by, run.approved_by) == ("rkeller", "pfrei")
    assert run.params == {"userId": JANA, "groupId": FINANCE, "requestTicketId": ticket}

    await finish_runs(session, deferred)
    await run_reconciler(session, deferred)
    caller.use("aweber")
    user = (await client.get(f"/identity/users/{JANA}")).json()
    [granted] = [m for m in user["memberships"] if m["groupId"] == FINANCE]
    assert granted["state"] == "active"
    assert granted["provenance"]["nextReviewAt"] is not None
    assert [a["approverId"] for a in granted["provenance"]["approvals"]] == ["msteiner", "pfrei"]
    assert await _state(session, ticket) == "implemented"
    edges = await session.scalar(
        select(func.count())
        .select_from(Edge)
        .where(Edge.from_id == f"user:{JANA}", Edge.to_id == f"group:{FINANCE}")
        .where(Edge.kind == EdgeKind.MEMBER_OF)
    )
    assert edges == 1


async def test_a_rejected_request_is_closed_without_a_run(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    ticket, _ = await _submit(client, caller)
    caller.use("msteiner")
    await client.post(f"/tickets/{ticket}/decision", json={"decision": "reject"})
    await run_reconciler(session, deferred)
    assert deferred.run_ids == []
    caller.use("aweber")
    user = (await client.get(f"/identity/users/{JANA}")).json()
    assert [m["state"] for m in user["memberships"] if m["groupId"] == FINANCE] == ["rejected"]


async def test_a_failed_run_marks_the_membership_failed_and_keeps_the_ticket_approved(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    ticket, _ = await _submit(client, caller)
    for approver in ("msteiner", "pfrei"):
        caller.use(approver)
        await client.post(f"/tickets/{ticket}/decision", json={"decision": "approve"})
    await run_reconciler(session, deferred)
    await finish_runs(session, deferred, ActionRunStatus.FAILED)
    await run_reconciler(session, deferred)
    caller.use("aweber")
    user = (await client.get(f"/identity/users/{JANA}")).json()
    assert [m["state"] for m in user["memberships"] if m["groupId"] == FINANCE] == ["failed"]
    assert await _state(session, ticket) == "approved"


@pytest.mark.parametrize(
    ("group", "user", "status", "reason"),
    [
        ("gg-unknown", JANA, 422, None),
        ("gg-orphan", JANA, 409, "group_has_no_owner"),
        (FINANCE, "msteiner", 409, "beneficiary_is_group_owner"),
        ("gg-zh-office-users", JANA, 409, "already_member"),
        (FINANCE, "nobody", 422, None),
    ],
)
async def test_invalid_requests_are_refused(
    client: httpx.AsyncClient,
    caller: Caller,
    group: str,
    user: str,
    status: int,
    reason: str | None,
) -> None:
    _, response = await _submit(client, caller, group=group, user=user)
    assert response.status_code == status, response.text
    if reason is not None:
        assert response.json()["details"]["reason"] == reason


async def test_the_group_owner_cannot_file_a_request_for_their_own_group(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    _, response = await _submit(client, caller, who="msteiner")
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "requester_is_group_owner"


async def test_ticket_checks(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """A ticket no longer open and a wrong ticket type are refused. Neither requester nor
    working the ticket: hidden (404) or denied (403). Nothing is attached to the refused
    tickets."""
    ticket, first = await _submit(client, caller)
    assert first.status_code == 201
    _, not_open_any_more = await _submit(client, caller, ticket_id=ticket, group="gg-zh-soc")
    assert not_open_any_more.status_code == 409
    assert not_open_any_more.json()["details"]["reason"] == "ticket_state"
    joiner = await create_ticket(client, caller, "rkeller", "joiner")
    _, wrong_type = await _submit(client, caller, ticket_id=joiner)
    assert wrong_type.status_code == 422
    assert wrong_type.json()["details"]["field"] == "ticketId"
    other = await create_ticket(client, caller, "rkeller", "access_request")
    _, stranger = await _submit(client, caller, ticket_id=other, who="avogel")
    assert stranger.status_code == 404
    _, auditor = await _submit(client, caller, ticket_id=other, who="aweber")
    assert auditor.status_code == 403
    attached = await session.scalar(
        select(func.count()).select_from(Provenance).where(Provenance.request_ticket_id == other)
    )
    assert attached == 0


async def test_the_iam_team_may_attach_a_request_filed_by_someone_else(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await create_ticket(client, caller, "rkeller", "access_request")
    _, response = await _submit(client, caller, ticket_id=ticket, who="lhofer")
    assert response.status_code == 201, response.text


async def test_reads_need_a_business_role(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("tadmin")
    assert (await client.get(f"/identity/users/{JANA}")).status_code == 403
    assert (await client.get("/identity/role-templates")).status_code == 403
    caller.use("aweber")
    assert (await client.get("/identity/users/nobody")).status_code == 404
    assert (await client.get("/identity/groups/gg-unknown")).status_code == 404
    group = (await client.get(f"/identity/groups/{FINANCE}")).json()
    assert group["group"]["ownerId"] == "msteiner"
    assert group["memberships"] == []
    templates = (await client.get("/identity/role-templates")).json()
    assert "finance-accountant" in [t["id"] for t in templates]
