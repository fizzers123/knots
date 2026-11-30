"""Access reviews (confirm, revoke) and response actions with four-eyes."""

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import apply_system_row_security
from vibesoar_api.identity.store import load_group, seed_membership
from vibesoar_contracts.enums import ActionRunStatus
from vibesoar_db.models import ActionRun, Provenance, Ticket

from .conftest import (
    INCIDENT,
    JANA,
    NOW,
    Caller,
    Deferred,
    create_ticket,
    finish_runs,
    run_reconciler,
)

ADVISORY = "gg-zh-client-advisory"


async def _review(client: httpx.AsyncClient, caller: Caller, session: AsyncSession) -> str:
    group = await load_group(session, ADVISORY)
    assert group is not None
    await seed_membership(
        session,
        user_id="tmeyer",
        group=group,
        request_ticket_id="ACC-REQ-29815",
        reason="x",
        now=NOW,
    )
    ticket = await create_ticket(client, caller, "lhofer", "access_review")
    caller.use("lhofer")
    response = await client.post(
        "/identity/access-reviews", json={"ticketId": ticket, "groupId": ADVISORY}
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["ownerId"] == "nbaumann"
    assert {i["userId"] for i in body["items"]} == {JANA, "tmeyer"}
    assert body["openItems"] == 2
    return ticket


async def test_owner_confirms_and_revokes(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, deferred: Deferred
) -> None:
    ticket = await _review(client, caller, session)
    caller.use("nbaumann")
    confirmed = await client.post(
        f"/identity/access-reviews/{ticket}/decisions",
        json={"userId": JANA, "decision": "confirm"},
    )
    assert confirmed.status_code == 200, confirmed.text
    review_at = await session.scalar(
        select(Provenance.next_review_at).where(
            Provenance.object_id == f"group:{ADVISORY}:member:{JANA}"
        )
    )
    assert review_at is not None
    assert review_at > NOW

    revoked = await client.post(
        f"/identity/access-reviews/{ticket}/decisions",
        json={"userId": "tmeyer", "decision": "revoke", "note": "Moved to operations"},
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["openItems"] == 0
    [run_id] = deferred.run_ids
    run = await session.scalar(select(ActionRun).where(ActionRun.id == run_id))
    assert run is not None
    assert (run.action_id, run.requested_by, run.status) == (
        "directory.remove_group_member",
        "nbaumann",
        ActionRunStatus.QUEUED,
    )
    await finish_runs(session, deferred)
    await run_reconciler(session, deferred)
    caller.use("aweber")
    group = (await client.get(f"/identity/groups/{ADVISORY}")).json()
    assert {m["userId"]: m["state"] for m in group["memberships"]} == {
        JANA: "active",
        "tmeyer": "removed",
    }

    caller.use("nbaumann")
    twice = await client.post(
        f"/identity/access-reviews/{ticket}/decisions",
        json={"userId": JANA, "decision": "revoke"},
    )
    assert twice.status_code == 409


async def test_only_the_owner_reviews_and_never_their_own_access(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    ticket = await _review(client, caller, session)
    caller.use("lhofer")
    other = await client.post(
        f"/identity/access-reviews/{ticket}/decisions",
        json={"userId": JANA, "decision": "confirm"},
    )
    assert other.status_code == 403
    assert other.json()["details"]["reason"] == "not_group_owner"
    caller.use("nbaumann")
    missing = await client.post(
        f"/identity/access-reviews/{ticket}/decisions",
        json={"userId": "msteiner", "decision": "confirm"},
    )
    assert missing.status_code == 404


async def test_review_of_an_empty_group_is_refused(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    ticket = await create_ticket(client, caller, "lhofer", "access_review")
    caller.use("lhofer")
    response = await client.post(
        "/identity/access-reviews", json={"ticketId": ticket, "groupId": "gg-zh-soc"}
    )
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "nothing_to_review"


async def test_reset_password_needs_a_second_responder(
    client: httpx.AsyncClient, caller: Caller, deferred: Deferred
) -> None:
    """An ``analyst_l2`` may not approve a high-risk action."""
    caller.use("avogel")
    response = await client.post(
        "/identity/response-actions",
        json={"ticketId": INCIDENT, "userId": JANA, "action": "reset_password"},
    )
    assert response.status_code == 202, response.text
    [run] = response.json()["runs"]
    assert run["run"]["actionId"] == "directory.reset_password"
    assert run["run"]["status"] == "waiting_for_approval"
    assert run["run"]["params"]["reason"] == f"Incident response {INCIDENT}"
    assert [a["step"] for a in run["approvals"]] == [1]
    run_id = run["run"]["id"]

    own = await client.post(
        f"/identity/action-runs/{run_id}/decision", json={"decision": "approve"}
    )
    assert own.status_code == 403
    assert own.json()["details"]["reason"] == "self_approval"
    analyst_l2 = "rkeller"
    caller.use(analyst_l2)
    junior = await client.post(
        f"/identity/action-runs/{run_id}/decision", json={"decision": "approve"}
    )
    assert junior.status_code == 403
    assert junior.json()["details"]["reason"] == "not_eligible_approver"
    caller.use("skaufmann")
    ok = await client.post(f"/identity/action-runs/{run_id}/decision", json={"decision": "approve"})
    assert ok.status_code == 200, ok.text
    assert ok.json()["run"]["approvedBy"] == "skaufmann"
    assert [str(r) for r in deferred.run_ids] == [run_id]
    again = await client.post(
        f"/identity/action-runs/{run_id}/decision", json={"decision": "approve"}
    )
    assert again.status_code == 409


async def test_revoke_sessions_and_mfa_reregistration(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    caller.use("avogel")
    ids = []
    for action in ("revoke_sessions", "require_mfa_reregistration"):
        response = await client.post(
            "/identity/response-actions",
            json={"ticketId": INCIDENT, "userId": JANA, "action": action},
        )
        assert response.status_code == 202, response.text
        ids.append(response.json()["runs"][0]["run"]["actionId"])
        assert response.json()["runs"][0]["run"]["params"]["userIds"] == [JANA]
    assert ids == ["entra.revoke_sessions", "entra.require_mfa_reregistration"]
    caller.use("aweber")
    listed = (await client.get(f"/identity/tickets/{INCIDENT}/action-runs")).json()
    assert {r["title"] for r in listed} == {
        "Revoke sign-in sessions",
        "Require MFA re-registration",
    }


async def test_response_action_refusals(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """For an ``analyst_l1`` high risk is above the ceiling; a caller not in the incident's
    group cannot see it."""
    body = {"ticketId": INCIDENT, "userId": JANA, "action": "reset_password"}
    analyst_l1 = "lmeier"
    caller.use(analyst_l1)
    low = await client.post("/identity/response-actions", json=body)
    assert low.status_code == 403
    assert low.json()["details"]["reason"] == "risk_too_high"
    not_in_the_incidents_group = "bfrei"
    caller.use(not_in_the_incidents_group)
    assert (await client.post("/identity/response-actions", json=body)).status_code == 404
    caller.use("avogel")
    unknown = await client.post("/identity/response-actions", json={**body, "userId": "nobody"})
    assert unknown.status_code == 422
    bad = await client.post("/identity/response-actions", json={**body, "action": "wipe"})
    assert bad.status_code == 422
    not_incident = await client.post(
        "/identity/response-actions", json={**body, "ticketId": "ACC-REQ-29815"}
    )
    assert not_incident.status_code in {404, 422}
    await apply_system_row_security(session)
    ticket = await session.scalar(select(Ticket).where(Ticket.id == INCIDENT))
    assert ticket is not None
    ticket.state = "resolved"
    await session.flush()
    resolved = await client.post("/identity/response-actions", json=body)
    assert resolved.status_code == 409
    assert resolved.json()["details"]["reason"] == "incident_resolved"


async def test_temporary_removal_refusals(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("avogel")
    base = {"ticketId": INCIDENT, "userId": JANA, "reason": "x"}
    duplicate = await client.post(
        "/identity/temporary-removals", json={**base, "groupIds": [ADVISORY, ADVISORY]}
    )
    assert duplicate.status_code == 422
    not_member = await client.post(
        "/identity/temporary-removals", json={**base, "groupIds": ["gg-zh-finance"]}
    )
    assert not_member.status_code == 409
    assert not_member.json()["details"]["reason"] == "not_active"
    first = await client.post("/identity/temporary-removals", json={**base, "groupIds": [ADVISORY]})
    assert first.status_code == 202
    second = await client.post(
        "/identity/temporary-removals", json={**base, "groupIds": [ADVISORY]}
    )
    assert second.status_code == 409


async def test_unknown_runs_are_not_found(client: httpx.AsyncClient, caller: Caller) -> None:
    caller.use("skaufmann")
    response = await client.post(
        "/identity/action-runs/00000000-0000-4000-8000-000000000000/decision",
        json={"decision": "approve"},
    )
    assert response.status_code == 404
