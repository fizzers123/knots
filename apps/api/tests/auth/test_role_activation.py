"""LV-040 acceptance, end to end: a real session, the real store, PostgreSQL, the audit chain.

- a session starts with the default role only;
- activation needs step-up where R2 says so, refuses conflicts and ineligible roles, and
  expires server side;
- each activation, deactivation and expiry writes exactly one audit record, and the
  active roles are on every audit record;
- a role removed in the IdP drops at the next request.

The tests follow the rules: R1, the session starts with the default role only; R2,
activation, step-up and time box; R3, conflicts, also under parallel requests; then
expiry, deactivation and the end of the session; R6, audit, and eligibility follows the
IdP; R7, listing and rate limits; FT-080, ending a privilege is KNOTS' bookkeeping, never
refused.
"""

import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from vibesoar_api.auth.events import AuthEventType
from vibesoar_api.auth.sessions import InMemorySessionStore
from vibesoar_contracts.enums import Classification, Priority, Role, TicketType
from vibesoar_contracts.org import Session as SessionContract
from vibesoar_db.models import RoleActivation, Ticket
from vibesoar_db.rls import as_system_writer

from .roles_db import ADMIN, HIDDEN, INCIDENT, MSTEINER, RKELLER, RolesWorld

ROLES = "/api/v1/me/roles"
VALID_IBAN = "CH93 0076 2011 6238 5295 7"


def _payload(record_details: object) -> dict[str, object]:
    assert isinstance(record_details, dict)
    payload = record_details["payload"]
    assert isinstance(payload, dict)
    return payload


def _reason(response: httpx.Response) -> object:
    return response.json()["details"].get("reason")


async def test_session_starts_with_the_default_role_only(world: RolesWorld) -> None:
    await world.login()

    me = await world.me()
    assert me.user.roles == [Role.ANALYST_L2, Role.EMPLOYEE]
    assert await world.roles() == ["analyst_l2", "employee"]
    assert me.eligible_roles == [
        Role.ANALYST_L1,
        Role.ANALYST_L2,
        Role.EMPLOYEE,
        Role.INCIDENT_RESPONDER,
    ]
    assert me.default_role is Role.ANALYST_L2
    assert [(a.role.value, a.source.value) for a in me.active_roles] == [
        ("employee", "always"),
        ("analyst_l2", "default"),
    ]
    rules = {r.role: r for r in me.role_rules}
    assert rules[Role.INCIDENT_RESPONDER].step_up_required is True
    assert rules[Role.ANALYST_L1].step_up_required is False
    assert rules[Role.EMPLOYEE].always_active is True
    (record,) = world.audit("role.")
    assert record.action == "role.activated"
    assert _payload(record.details)["reason"] == "default"


async def test_without_the_attribute_the_least_privileged_role_starts(world: RolesWorld) -> None:
    """AN-045: msteiner's eligible roles all need step-up, so nothing opens by default
    (before: ``["approver"]``)."""
    claims = {k: v for k, v in RKELLER.items() if k != "knots_default_role"}
    await world.login(claims)
    assert await world.roles() == ["employee"]

    await world.client.post("/api/v1/auth/logout")
    world.harness.client.cookies.clear()
    await world.login(MSTEINER | {"knots_default_role": "root"})
    assert await world.roles() == []


async def test_a_step_up_role_never_opens_by_default(world: RolesWorld) -> None:
    """AN-045: the IdP naming ``approver`` does not open it; the session starts with no
    role active, writes no activation, and ``approver`` opens only with a fresh step-up."""
    await world.login(MSTEINER)
    me = await world.me()
    assert (me.user.roles, me.active_roles, me.default_role) == ([], [], None)
    assert world.audit("role.") == []
    assert (await world.activate("approver")).status_code == 401
    await world.work_as("approver")
    assert await world.roles() == ["approver"]
    (record,) = world.audit("role.activated")
    assert _payload(record.details)["reason"] == "requested"


async def test_a_platform_admin_starts_without_a_role_and_activates_for_four_hours(
    world: RolesWorld,
) -> None:
    """AN-045 (before: ``platform_admin`` opened by default until 12:00, four hours)."""
    await world.login(ADMIN)
    me = await world.me()
    assert (me.active_roles, me.default_role) == ([], None)
    await world.work_as("platform_admin")
    (admin,) = (await world.me()).active_roles
    assert admin.role is Role.PLATFORM_ADMIN
    assert admin.expires_at == datetime(2026, 10, 29, 12, 0, 5, tzinfo=UTC)


async def test_an_analyst_role_activates_without_step_up(world: RolesWorld) -> None:
    await world.login()

    response = await world.activate("analyst_l1", durationMinutes=60, ticketId=INCIDENT)

    assert response.status_code == 200, response.text
    assert response.json()["user"]["roles"] == ["analyst_l1", "analyst_l2", "employee"]
    assert await world.roles() == ["analyst_l1", "analyst_l2", "employee"]
    with Session(world.engine) as s:
        row = s.scalars(select(RoleActivation).where(RoleActivation.role == "analyst_l1")).one()
    assert row.ticket_id == INCIDENT
    assert row.justification == "Covering the late shift"
    assert row.expires_at - row.started_at == timedelta(minutes=60)


async def test_a_privileged_role_needs_a_fresh_step_up(world: RolesWorld) -> None:
    await world.login()

    refused = await world.activate("incident_responder")
    assert refused.status_code == 401
    assert refused.json()["code"] == "step_up_required"
    assert refused.json()["details"] == {
        "reason": "step_up_required",
        "stepUpUrl": "/api/v1/auth/step-up",
        "maxAgeSeconds": 300,
    }
    assert "incident_responder" not in await world.roles()

    await world.step_up()
    world.harness.clock.advance(minutes=6)
    stale = await world.activate("incident_responder")
    assert stale.status_code == 401

    await world.step_up()
    allowed = await world.activate("incident_responder")
    assert allowed.status_code == 200, allowed.text
    assert "incident_responder" in await world.roles()


async def test_refusals(world: RolesWorld) -> None:
    """The audit trail holds the default role, the attempt at a role rkeller is not
    eligible for, and the justification with client data (RR-6)."""
    await world.login()

    not_eligible = await world.activate("approver")
    assert (not_eligible.status_code, _reason(not_eligible)) == (403, "not_eligible")
    always = await world.activate("employee")
    assert (always.status_code, _reason(always)) == (409, "always_active")
    again = await world.activate("analyst_l2")
    assert (again.status_code, _reason(again)) == (409, "already_active")
    unknown = await world.activate("superuser")
    assert unknown.status_code == 422
    too_long = await world.activate("analyst_l1", durationMinutes=481)
    assert too_long.status_code == 422
    cid = await world.activate("analyst_l1", justification=f"Refund to {VALID_IBAN}")
    assert (cid.status_code, _reason(cid)) == (422, "possible_client_data")
    hidden = await world.activate("analyst_l1", ticketId=HIDDEN)
    missing = await world.activate("analyst_l1", ticketId="SEC-INC-99999")
    assert (hidden.status_code, _reason(hidden)) == (422, "ticket_unknown")
    assert hidden.json() == missing.json()
    records = world.audit("role.")
    assert [r.action for r in records] == [
        "role.activated",
        "role.activation_refused",
        "role.activation_refused",
    ]
    assert [_payload(r.details)["reason"] for r in records[1:]] == [
        "not_eligible",
        "possible_client_data",
    ]


async def test_admin_time_box_is_four_hours(world: RolesWorld) -> None:
    await world.login(ADMIN)
    await world.step_up()

    response = await world.activate("platform_admin", durationMinutes=300)

    assert response.status_code == 422
    assert response.json()["details"]["maxDurationMinutes"] == 240


async def test_conflicting_roles_are_refused(world: RolesWorld) -> None:
    await world.login(MSTEINER)
    await world.work_as("approver")

    conflict = await world.activate("auditor")
    assert conflict.status_code == 409
    assert conflict.json()["details"] == {"reason": "role_conflict", "conflictsWith": ["approver"]}

    ended = await world.client.delete(f"{ROLES}/approver")
    assert ended.status_code == 200, ended.text
    assert ended.json()["user"]["roles"] == []
    switched = await world.activate("auditor", justification="Quarterly access review")
    assert switched.status_code == 200, switched.text
    assert await world.roles() == ["auditor"]
    me = await world.me()
    assert [c.model_dump(mode="json", by_alias=True) for c in me.conflicts] == [
        {"role": "approver", "rule": "auditor_alone", "conflictsWith": ["auditor"]},
        {"role": "auditor", "rule": "auditor_alone", "conflictsWith": ["approver"]},
    ]


async def test_parallel_conflicting_activations_never_both_succeed(world: RolesWorld) -> None:
    await world.login(MSTEINER)
    await world.step_up()

    for _ in range(3):
        first, second = await asyncio.gather(world.activate("approver"), world.activate("auditor"))
        statuses = sorted([first.status_code, second.status_code])
        assert statuses == [200, 409], (first.text, second.text)
        roles = await world.roles()
        assert roles in (["approver"], ["auditor"])
        await world.client.delete(f"{ROLES}/{roles[0]}")


async def test_parallel_duplicate_activations_open_one_row(world: RolesWorld) -> None:
    await world.login()

    results = await asyncio.gather(*(world.activate("analyst_l1") for _ in range(4)))

    assert sorted(r.status_code for r in results) == [200, 409, 409, 409]
    default_and_one = 2
    assert len(world.audit("role.activated")) == default_and_one


async def test_conflicts_are_per_person_across_browsers(world: RolesWorld) -> None:
    """R3 is separation of duties: a second browser cannot be the auditor while the first
    one is the approver. Once the first browser signs out, the second may switch."""
    await world.login(MSTEINER)
    await world.work_as("approver")
    async with world.second_browser() as other:
        await other.login(MSTEINER)
        assert await other.roles() == []
        await other.step_up()
        refused = await other.activate("auditor", justification="Quarterly access review")
        assert refused.status_code == 409
        assert refused.json()["details"] == {
            "reason": "role_conflict",
            "conflictsWith": ["approver"],
        }
        await world.client.post("/api/v1/auth/logout")
        allowed = await other.activate("auditor", justification="Quarterly access review")
        assert allowed.status_code == 200, allowed.text
    refusals = world.audit("role.activation_refused")
    assert [(r.outcome, _payload(r.details)["reason"]) for r in refusals] == [
        ("denied", "role_conflict")
    ]


async def test_a_new_sign_in_skips_a_default_that_conflicts_elsewhere(world: RolesWorld) -> None:
    """RR-6, with a default that needs no step-up (since AN-045 msteiner has none): the
    auditor in a second browser keeps the first one's new sign-in from its default. The
    activation is refused first, then the default role is skipped at the new sign-in."""
    claims = MSTEINER | {"roles": ["analyst_l2", "auditor"], "knots_default_role": "analyst_l2"}
    await world.login(claims)
    assert await world.roles() == ["analyst_l2"]
    async with world.second_browser() as other:
        await other.login(claims)
        assert (await other.client.delete(f"{ROLES}/analyst_l2")).status_code == 200
        await other.step_up()
        refused = await other.activate("auditor", justification="Quarterly access review")
        assert refused.status_code == 409
        await world.client.post("/api/v1/auth/logout")
        allowed = await other.activate("auditor", justification="Quarterly access review")
        assert allowed.status_code == 200, allowed.text
        world.harness.client.cookies.clear()
        await world.login(claims)
        assert await world.roles() == []
    refusals = world.audit("role.activation_refused")
    assert [r.outcome for r in refusals] == ["denied", "denied"]
    assert [_payload(r.details)["reason"] for r in refusals] == [
        "role_conflict",
        "default_conflict",
    ]


def _restart_the_api(sessions: InMemorySessionStore) -> None:
    sessions._items.clear()


async def test_rows_of_a_lost_session_never_block_and_are_closed(world: RolesWorld) -> None:
    """An API restart loses the in-memory sessions; their open rows close as session_ended
    at the person's next change instead of blocking them until expiry. Since AN-045 the
    new session opens no default approver, so only the lost row closes."""
    await world.login(MSTEINER)
    await world.work_as("approver")
    sessions = world.harness.runtime.sessions
    assert isinstance(sessions, InMemorySessionStore)
    _restart_the_api(sessions)
    world.harness.client.cookies.clear()

    await world.login(MSTEINER)
    await world.step_up()
    allowed = await world.activate("auditor", justification="Quarterly access review")

    assert allowed.status_code == 200, allowed.text
    ended = [_payload(r.details) for r in world.audit("role.deactivated")]
    assert [(p["role"], p["reason"]) for p in ended] == [("approver", "session_ended")]


async def test_an_ineligible_attempt_is_audited_as_denied(world: RolesWorld) -> None:
    """``incident_responder`` needs a step-up: that is a flow step, not recorded."""
    await world.login()
    await world.activate("platform_admin")
    await world.activate("incident_responder")

    (record,) = world.audit("role.activation_refused")
    assert (record.outcome, record.actor_id) == ("denied", "rkeller")
    assert _payload(record.details)["reason"] == "not_eligible"


async def test_without_a_duration_the_role_default_applies(world: RolesWorld) -> None:
    await world.login(ADMIN)
    await world.step_up()
    response = await world.client.post(
        ROLES, json={"role": "platform_admin", "justification": "Rotate connector secrets"}
    )
    assert response.status_code == 200, response.text
    (admin,) = SessionContract.model_validate_json(response.content).active_roles
    assert admin.expires_at - admin.since == timedelta(hours=4)


async def test_an_activation_expires_server_side_with_one_record(world: RolesWorld) -> None:
    """Many parallel requests right at expiry: none sees the role, one expiry record."""
    await world.login()
    await world.activate("analyst_l1", durationMinutes=15)
    world.harness.clock.advance(minutes=10)
    assert "analyst_l1" in await world.roles()

    world.harness.clock.advance(minutes=5)
    seen = await asyncio.gather(*(world.roles() for _ in range(5)))
    assert all("analyst_l1" not in roles for roles in seen)
    (expired,) = world.audit("role.expired")
    assert _payload(expired.details)["role"] == "analyst_l1"
    assert expired.actor_id == "vibesoar"
    with Session(world.engine) as s:
        row = s.scalars(select(RoleActivation).where(RoleActivation.role == "analyst_l1")).one()
    assert row.end_reason == "expired"
    assert row.ended_at == row.expires_at


async def test_expiry_holds_even_before_the_row_is_closed(world: RolesWorld) -> None:
    """The check is by time on every request, never by the row being closed."""
    await world.login()
    await world.activate("analyst_l1", durationMinutes=15)
    world.harness.clock.advance(minutes=10)
    await world.roles()
    world.harness.clock.advance(minutes=5)
    me = await world.me()
    assert Role.ANALYST_L1 not in me.user.roles


async def test_deactivate_writes_one_record(world: RolesWorld) -> None:
    await world.login()
    await world.activate("analyst_l1")

    ended = await world.client.delete(f"{ROLES}/analyst_l1")
    assert ended.status_code == 200
    again = await world.client.delete(f"{ROLES}/analyst_l1")
    assert (again.status_code, _reason(again)) == (409, "not_active")
    employee = await world.client.delete(f"{ROLES}/employee")
    assert (employee.status_code, _reason(employee)) == (409, "always_active")

    (record,) = world.audit("role.deactivated")
    payload = _payload(record.details)
    assert (payload["role"], payload["reason"]) == ("analyst_l1", "deactivated")
    assert payload["activeRoles"] == ["analyst_l2", "employee"]
    assert payload["actorRoles"] == ["analyst_l1", "analyst_l2", "employee"]


async def test_sign_out_ends_every_activation(world: RolesWorld) -> None:
    await world.login()
    await world.activate("analyst_l1")

    await world.client.post("/api/v1/auth/logout")

    ended = world.audit("role.deactivated")
    assert sorted(str(_payload(r.details)["role"]) for r in ended) == ["analyst_l1", "analyst_l2"]
    assert {_payload(r.details)["reason"] for r in ended} == {"session_ended"}
    with Session(world.engine) as s:
        assert (
            s.scalars(select(RoleActivation).where(RoleActivation.ended_at.is_(None))).all() == []
        )


async def test_a_new_session_starts_again_with_the_default_only(world: RolesWorld) -> None:
    await world.login()
    await world.activate("analyst_l1")
    await world.client.post("/api/v1/auth/logout")
    world.harness.client.cookies.clear()

    await world.login()

    assert await world.roles() == ["analyst_l2", "employee"]


async def test_step_up_rotates_the_cookie_and_keeps_the_activations(world: RolesWorld) -> None:
    await world.login()
    await world.activate("analyst_l1")
    before = world.harness.session_cookie()

    await world.step_up()

    assert world.harness.session_cookie() != before
    assert "analyst_l1" in await world.roles()
    after = world.harness.session_cookie() or ""
    world.client.cookies.set("__Host-vibesoar_session", before or "")
    stale = await world.client.get("/probe/roles")
    world.client.cookies.set("__Host-vibesoar_session", after)
    assert stale.status_code == 401


async def test_every_change_writes_exactly_one_record_and_the_roles_of_the_actor(
    world: RolesWorld,
) -> None:
    await world.login()
    await world.activate("analyst_l1", ticketId=INCIDENT)
    await world.step_up()
    await world.activate("incident_responder")
    await world.client.delete(f"{ROLES}/analyst_l1")
    probe = await world.client.post("/probe/change")
    assert probe.status_code == 200

    records = world.audit()
    role_records = [r for r in records if r.action.startswith("role.")]
    assert [r.action for r in role_records] == [
        "role.activated",
        "role.activated",
        "role.activated",
        "role.deactivated",
    ]
    ids = [_payload(r.details)["activationId"] for r in role_records]
    one_activation_per_row = 3
    assert len(set(ids)) == one_activation_per_row
    (probed,) = [r for r in records if r.action == "probe.changed"]
    assert _payload(probed.details)["actorRoles"] == [
        "analyst_l2",
        "employee",
        "incident_responder",
    ]
    for record in role_records[1:]:
        assert "actorRoles" in _payload(record.details), record.action
    linked = _payload(role_records[1].details)
    assert linked["ticketId"] == INCIDENT
    assert "justification" not in str(role_records[1].details)
    assert "Covering the late shift" not in str(role_records[1].details)


async def test_rows_can_only_be_closed(world: RolesWorld) -> None:
    """The test clock lies in the past, so the row closes within its time box (RR-7
    checks it)."""
    await world.login()
    with Session(world.engine) as s, s.begin():
        s.execute(text("SET LOCAL ROLE app_rw"))
        with pytest.raises(DBAPIError), s.begin_nested():
            s.execute(text("UPDATE role_activations SET expires_at = expires_at + '1 day'"))
        with pytest.raises(DBAPIError), s.begin_nested():
            s.execute(text("DELETE FROM role_activations"))
        s.execute(
            text(
                "UPDATE role_activations SET ended_at = started_at + interval '1 minute', "
                "end_reason = 'deactivated'"
            )
        )
        with pytest.raises(DBAPIError), s.begin_nested():
            s.execute(text("UPDATE role_activations SET end_reason = 'expired'"))


async def test_a_role_removed_in_the_idp_drops_at_the_next_request(world: RolesWorld) -> None:
    await world.login()
    await world.step_up()
    await world.activate("incident_responder")
    assert "incident_responder" in await world.roles()

    world.harness.idp.change_user("rkeller", roles=["employee", "analyst_l1", "analyst_l2"])
    world.harness.clock.advance(seconds=60)

    assert await world.roles() == ["analyst_l2", "employee"]
    me = await world.me()
    assert Role.INCIDENT_RESPONDER not in me.eligible_roles
    (closed,) = world.audit("role.deactivated")
    assert _payload(closed.details)["reason"] == "ineligible"
    changed = [e for e in world.harness.sink.events if e.type is AuthEventType.ELIGIBILITY_CHANGED]
    assert [e.roles_removed for e in changed] == [("incident_responder",)]
    again = await world.activate("incident_responder")
    assert (again.status_code, _reason(again)) == (403, "not_eligible")


async def test_refresh_runs_once_for_parallel_requests(world: RolesWorld) -> None:
    await world.login()
    world.harness.clock.advance(seconds=61)

    results = await asyncio.gather(*(world.roles() for _ in range(5)))

    assert all(r == ["analyst_l2", "employee"] for r in results)
    assert world.harness.idp.refreshes == ["refresh_token"]


async def test_the_idp_ending_the_session_ends_it_here(world: RolesWorld) -> None:
    await world.login()
    world.harness.idp.ended.add("rkeller")
    world.harness.clock.advance(seconds=61)

    response = await world.client.get("/probe/roles")

    assert response.status_code == 401
    expired = [e for e in world.harness.sink.events if e.type is AuthEventType.SESSION_EXPIRED]
    assert [e.reason for e in expired] == ["idp_session_ended"]
    assert [_payload(r.details)["reason"] for r in world.audit("role.deactivated")] == [
        "session_ended"
    ]


async def test_an_unreachable_idp_holds_the_last_eligibility_then_fails_closed(
    world: RolesWorld,
) -> None:
    await world.login()
    world.harness.idp.down = True
    for _ in range(4):
        world.harness.clock.advance(minutes=3)
        assert await world.roles() == ["analyst_l2", "employee"]

    world.harness.clock.advance(minutes=3)
    response = await world.client.get("/probe/roles")

    assert response.status_code == 401
    expired = [e for e in world.harness.sink.events if e.type is AuthEventType.SESSION_EXPIRED]
    assert [e.reason for e in expired] == ["eligibility_unverified"]


async def test_without_a_refresh_token_eligibility_goes_stale_and_the_session_ends(
    world: RolesWorld,
) -> None:
    await world.login()
    sessions = world.harness.runtime.sessions
    assert isinstance(sessions, InMemorySessionStore)
    for key, stored in list(sessions._items.items()):
        sessions._items[key] = replace(stored, refresh_token=None)
    for _ in range(4):
        world.harness.clock.advance(minutes=3)
        assert await world.roles() == ["analyst_l2", "employee"]
    world.harness.clock.advance(minutes=3)

    assert (await world.client.get("/probe/roles")).status_code == 401
    assert world.harness.idp.refreshes == []


async def test_listing_is_own_unless_auditor(world: RolesWorld) -> None:
    await world.login()
    await world.activate("analyst_l1")
    own = await world.client.get("/api/v1/role-activations")
    assert own.status_code == 200
    assert {i["userId"] for i in own.json()["items"]} == {"rkeller"}
    other = await world.client.get("/api/v1/role-activations", params={"userId": "msteiner"})
    assert other.status_code == 403
    await world.client.post("/api/v1/auth/logout")
    world.harness.client.cookies.clear()

    await world.login(MSTEINER)
    await world.work_as("approver")
    approver_view = await world.client.get("/api/v1/role-activations", params={"userId": "rkeller"})
    assert approver_view.status_code == 403
    await world.client.delete(f"{ROLES}/approver")
    await world.activate("auditor", justification="Quarterly access review")
    everyone = await world.client.get("/api/v1/role-activations", params={"limit": 2})
    assert everyone.status_code == 200, everyone.text
    first = everyone.json()
    assert len(first["items"]) == 2
    rest = await world.client.get(
        "/api/v1/role-activations", params={"limit": 50, "cursor": first["nextCursor"]}
    )
    users = {i["userId"] for i in first["items"] + rest.json()["items"]}
    assert users == {"rkeller", "msteiner"}
    assert len(first["items"]) + len(rest.json()["items"]) == 4
    reads = world.audit("role_activations.read")
    assert len(reads) == 2
    assert {r.actor_id for r in reads} == {"msteiner"}
    bad = await world.client.get("/api/v1/role-activations", params={"cursor": "%%%"})
    assert bad.status_code == 422


async def test_role_changes_are_rate_limited(world: RolesWorld) -> None:
    await world.login()
    statuses = []
    for _ in range(11):
        statuses.append((await world.activate("analyst_l1")).status_code)
        statuses.append((await world.client.delete(f"{ROLES}/analyst_l1")).status_code)
    assert statuses[:20] == [200] * 20
    assert statuses[20:] == [429, 429]


JUSTIFYING = "SEC-INC-48291"
"""A confidential case of rkeller's team that justifies his activation, then goes out of
his sight (raised to ``cid``, which he does not read)."""


def _justifying_case(world: RolesWorld) -> None:
    with Session(world.engine) as s, s.begin(), as_system_writer(s):
        s.add(
            Ticket(
                id=JUSTIFYING,
                type=TicketType.INCIDENT,
                title="Credential stealer on a laptop",
                state="in_progress",
                priority=Priority.HIGH,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id="soc-l2",
                assignee_id="rkeller",
                created_at=datetime(2026, 10, 29, 7, tzinfo=UTC),
            )
        )
        s.flush()


def _out_of_sight(world: RolesWorld) -> None:
    with Session(world.engine) as s, s.begin(), as_system_writer(s):
        s.execute(
            update(Ticket).where(Ticket.id == JUSTIFYING).values(classification=Classification.CID)
        )


async def test_a_role_ends_also_when_its_work_item_is_out_of_sight(world: RolesWorld) -> None:
    """The outbox takes an event of a work item only from a session that sees it (0040);
    the end of a role is KNOTS' own record, so it never depends on that."""
    _justifying_case(world)
    await world.login()
    activated = await world.activate("analyst_l1", ticketId=JUSTIFYING)
    assert activated.status_code == 200, activated.text
    _out_of_sight(world)
    ended = await world.client.delete(f"{ROLES}/analyst_l1")
    assert ended.status_code == 200, ended.text
    assert "analyst_l1" not in await world.roles()
    (record,) = world.audit("role.deactivated")
    assert record.actor_id == "rkeller"
    payload = _payload(record.details)
    assert (payload["role"], payload["reason"], payload["ticketId"]) == (
        "analyst_l1",
        "deactivated",
        JUSTIFYING,
    )


async def test_closing_another_browsers_activations_never_fails_an_activation(
    world: RolesWorld,
) -> None:
    """An activation with a work item runs in the person's scope, which declares the person
    (0040) and is kept over the request's commits. The closures KNOTS makes on the way,
    here the open activations of rkeller's first browser after it timed out
    (``_elsewhere``, after the request sweep's commit), are KNOTS' (``vibesoar``) and must
    not be refused in that transaction. The second browser stays live while the first one
    idles for 16 minutes."""
    await world.login()
    assert (await world.activate("analyst_l1", durationMinutes=60)).status_code == 200
    async with world.second_browser() as other:
        await other.login()
        world.harness.clock.advance(minutes=10)
        await other.roles()
        the_first_browser_idle_for_16_minutes = 6
        world.harness.clock.advance(minutes=the_first_browser_idle_for_16_minutes)
        response = await other.activate("analyst_l1", ticketId=INCIDENT)
        assert response.status_code == 200, response.text
    closed = [r for r in world.audit("role.deactivated") if r.actor_id == "vibesoar"]
    assert "analyst_l1" in {_payload(r.details)["role"] for r in closed}
    assert {_payload(r.details)["reason"] for r in closed} == {"session_ended"}
