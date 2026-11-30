"""Joiner, mover and leaver from role templates; the leaver runs at its scheduled time."""

from datetime import timedelta

import httpx
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.identity.store import load_user, save_user_identity, user_identity
from vibesoar_contracts.enums import EdgeKind
from vibesoar_db.models import ActionRun, Edge, Ticket, User

from .conftest import (
    ENTRA_FINANCE,
    JANA,
    JANA_GROUPS,
    NOW,
    Caller,
    Deferred,
    create_ticket,
    finish_runs,
    run_reconciler,
)

FINANCE_ACCOUNTANT = {
    "gg-zh-office-users",
    "gg-zh-finance",
    "gg-fs-zh01-finance-rw",
    "sg-m365-finance-apps",
}


async def _state(session: AsyncSession, ticket_id: str) -> str:
    return str(await session.scalar(select(Ticket.state).where(Ticket.id == ticket_id)))


async def _runs(session: AsyncSession, ticket_id: str) -> list[ActionRun]:
    return list(
        await session.scalars(
            select(ActionRun).where(ActionRun.ticket_id == ticket_id).order_by(ActionRun.action_id)
        )
    )


async def _memberships(client: httpx.AsyncClient, caller: Caller, user: str) -> dict[str, str]:
    previous = caller.principal
    caller.use("aweber")
    body = (await client.get(f"/identity/users/{user}")).json()
    caller.principal = previous
    return {m["groupId"]: m["state"] for m in body["memberships"]}


async def test_joiner_gets_the_groups_of_the_finance_accountant_template(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    ticket = await create_ticket(client, caller, "lhofer", "joiner")
    caller.use("lhofer")
    response = await client.post(
        "/identity/joiners",
        json={
            "ticketId": ticket,
            "userId": "lbrunner",
            "displayName": "Lea Brunner",
            "templateId": "finance-accountant",
        },
    )
    assert response.status_code == 201, response.text
    plan = response.json()
    assert set(plan["addGroupIds"]) == FINANCE_ACCOUNTANT
    assert plan["ticketState"] == "waiting_for_approval"
    assert {m["provenance"]["requestTicketId"] for m in plan["memberships"]} == {ticket}

    caller.use("lhofer")
    self_approval = await client.post(f"/tickets/{ticket}/decision", json={"decision": "approve"})
    assert self_approval.status_code in {403, 404}
    caller.use("pfrei")
    assert (
        await client.post(f"/tickets/{ticket}/decision", json={"decision": "approve"})
    ).status_code == 200

    await run_reconciler(session, deferred)
    runs = await _runs(session, ticket)
    assert sorted(r.action_id for r in runs) == [
        "directory.add_group_member",
        "directory.add_group_member",
        "directory.add_group_member",
        "entra.add_group_member",
    ]
    [cloud] = [r for r in runs if r.action_id == "entra.add_group_member"]
    assert cloud.params["groupId"] == ENTRA_FINANCE
    assert all(r.approved_by == "pfrei" and r.requested_by == "lhofer" for r in runs)

    await finish_runs(session, deferred)
    await run_reconciler(session, deferred)
    assert set((await _memberships(client, caller, "lbrunner")).values()) == {"active"}
    assert await _state(session, ticket) == "implemented"
    caller.use("aweber")
    profile = (await client.get("/identity/users/lbrunner")).json()
    assert profile["templateId"] == "finance-accountant"


async def test_joiner_refusals(client: httpx.AsyncClient, caller: Caller) -> None:
    ticket = await create_ticket(client, caller, "lhofer", "joiner")
    caller.use("lhofer")
    unknown = await client.post(
        "/identity/joiners",
        json={"ticketId": ticket, "userId": "x1", "displayName": "X", "templateId": "pilot"},
    )
    assert unknown.status_code == 422
    first = await client.post(
        "/identity/joiners",
        json={
            "ticketId": ticket,
            "userId": "lbrunner",
            "displayName": "Lea Brunner",
            "templateId": "client-advisor",
        },
    )
    assert first.status_code == 201
    again_ticket = await create_ticket(client, caller, "lhofer", "joiner")
    caller.use("lhofer")
    again = await client.post(
        "/identity/joiners",
        json={
            "ticketId": again_ticket,
            "userId": "lbrunner",
            "displayName": "Lea Brunner",
            "templateId": "soc-analyst",
        },
    )
    assert again.status_code == 409
    assert again.json()["details"]["reason"] == "already_joined"


async def _give_template(session: AsyncSession, user_id: str, template: str) -> None:
    user = await load_user(session, user_id, for_update=True)
    assert user is not None
    save_user_identity(user, user_identity(user).model_copy(update={"template_id": template}))
    await session.flush()


async def test_mover_adds_the_new_role_and_removes_the_old_one_when_effective(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    """The approval runs the additions; the removal waits for ``effectiveAt``."""
    await _give_template(session, JANA, "client-advisor")
    ticket = await create_ticket(client, caller, "lhofer", "mover")
    caller.use("lhofer")
    effective = NOW + timedelta(days=7)
    response = await client.post(
        "/identity/movers",
        json={
            "ticketId": ticket,
            "userId": JANA,
            "templateId": "finance-accountant",
            "effectiveAt": effective.isoformat(),
        },
    )
    assert response.status_code == 201, response.text
    plan = response.json()
    assert set(plan["addGroupIds"]) == {"gg-zh-finance", "sg-m365-finance-apps"}
    assert plan["removeGroupIds"] == ["gg-zh-client-advisory"]

    data_owner_owns_the_new_groups = "msteiner"
    caller.use(data_owner_owns_the_new_groups)
    assert (
        await client.post(f"/tickets/{ticket}/decision", json={"decision": "approve"})
    ).status_code == 200

    await run_reconciler(session, deferred)
    assert len(deferred.run_ids) == 2
    await finish_runs(session, deferred)
    await run_reconciler(session, deferred)
    states = await _memberships(client, caller, JANA)
    assert states["gg-zh-finance"] == "active"
    assert states["gg-zh-client-advisory"] == "active"
    assert await _state(session, ticket) == "approved"

    later = effective + timedelta(minutes=1)
    await run_reconciler(session, deferred, later)
    [removal] = deferred.run_ids
    run = await session.scalar(select(ActionRun).where(ActionRun.id == removal))
    assert run is not None
    assert run.action_id == "directory.remove_group_member"
    await finish_runs(session, deferred)
    await run_reconciler(session, deferred, later)
    assert (await _memberships(client, caller, JANA))["gg-zh-client-advisory"] == "removed"
    assert await _state(session, ticket) == "implemented"
    caller.use("aweber")
    assert (await client.get(f"/identity/users/{JANA}")).json()[
        "templateId"
    ] == "finance-accountant"


async def test_mover_without_new_access_is_refused(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await create_ticket(client, caller, "lhofer", "mover")
    caller.use("lhofer")
    response = await client.post(
        "/identity/movers",
        json={"ticketId": ticket, "userId": JANA, "templateId": "client-advisor"},
    )
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "no_new_access"
    assert await _state(session, ticket) == "open"


async def test_leaver_runs_automatically_at_the_scheduled_time(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    """Leavers need no approval. Nothing runs before the scheduled time, and a second pass
    changes nothing."""
    ticket = await create_ticket(client, caller, "lhofer", "leaver")
    caller.use("lhofer")
    effective = NOW + timedelta(days=1)
    response = await client.post(
        "/identity/leavers",
        json={"ticketId": ticket, "userId": JANA, "effectiveAt": effective.isoformat()},
    )
    assert response.status_code == 201, response.text
    assert response.json()["ticketState"] == "approved"
    assert set(response.json()["removeGroupIds"]) == set(JANA_GROUPS)

    await run_reconciler(session, deferred, NOW)
    assert deferred.run_ids == []

    at = effective + timedelta(seconds=30)
    await run_reconciler(session, deferred, at)
    actions = sorted(r.action_id for r in await _runs(session, ticket))
    assert actions == [
        "directory.disable_account",
        "directory.remove_group_member",
        "directory.remove_group_member",
        "directory.remove_group_member",
        "entra.revoke_sessions",
    ]
    assert len(deferred.run_ids) == 5
    caller.use("aweber")
    assert (await client.get(f"/identity/users/{JANA}")).json()["leaver"]["status"] == "running"

    await finish_runs(session, deferred)
    await run_reconciler(session, deferred, at)
    assert set((await _memberships(client, caller, JANA)).values()) == {"removed"}
    assert (await client.get(f"/identity/users/{JANA}")).json()["leaver"]["status"] == "completed"
    assert await _state(session, ticket) == "implemented"
    edges = await session.scalar(
        select(func.count())
        .select_from(Edge)
        .where(Edge.from_id == f"user:{JANA}", Edge.kind == EdgeKind.MEMBER_OF)
    )
    assert edges == 0
    assert await session.scalar(select(User.active).where(User.id == JANA)) is False

    report = await run_reconciler(session, deferred, at)
    assert report.counts == {}


async def test_a_leaver_cannot_be_scheduled_twice(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    for expected in (201, 409):
        ticket = await create_ticket(client, caller, "lhofer", "leaver")
        caller.use("lhofer")
        response = await client.post(
            "/identity/leavers",
            json={"ticketId": ticket, "userId": JANA, "effectiveAt": NOW.isoformat()},
        )
        assert response.status_code == expected, response.text


async def test_leaver_needs_an_aware_time_and_a_known_user(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await create_ticket(client, caller, "lhofer", "leaver")
    caller.use("lhofer")
    naive = await client.post(
        "/identity/leavers",
        json={"ticketId": ticket, "userId": JANA, "effectiveAt": "2026-11-30T17:00:00"},
    )
    assert naive.status_code == 422
    unknown = await client.post(
        "/identity/leavers",
        json={"ticketId": ticket, "userId": "nobody", "effectiveAt": NOW.isoformat()},
    )
    assert unknown.status_code == 422
