"""Regressions for the security review of LV-040 (RR-1 to RR-9).

Each test is the review's proof of concept turned around: it failed on the reviewed
branch and passes with the fix. The findings, in the order of the tests: RR-1, an
unreachable IdP; RR-2, the demo switch (its settings here; the UI flag and ``/readyz`` in
``test_demo_password_only``); RR-3, realm roles into the directory; RR-4, every outbox
event of the caller carries ``actorRoles``; RR-5, system closures record what the session
still holds; RR-6, refusals on the trail; RR-7, the time box in the database; RR-8, a late
request with the pre-step-up cookie; RR-9, no offline tokens.
"""

import asyncio
import time
from datetime import timedelta

import httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from vibesoar_api.auth import AuthSettings
from vibesoar_api.auth.directory import DbRoleDirectory, RoleSync, SyncSource
from vibesoar_contracts.enums import Role
from vibesoar_db.models import User

from .fakes import make_settings
from .roles_db import ADMIN, MSTEINER, RolesWorld

TOKEN_ENDPOINT = "/token"  # noqa: S105 - a URL path, not a secret
TIMEOUT = 0.3
"""The refresh timeout in these tests (2 s in production)."""
DEMO_ON = {"auth_demo_password_only": "true", "auth_demo_password_only_ack": "mfa-off-demo-only"}
SLOW = 3.0
"""How long the black-holed IdP keeps a refresh hanging (longer than the timeout)."""


def _payload(details: object) -> dict[str, object]:
    assert isinstance(details, dict)
    payload = details["payload"]
    assert isinstance(payload, dict)
    return payload


class BlackHole:
    """The IdP's token endpoint swallows requests; everything else answers."""

    def __init__(self, world: RolesWorld) -> None:
        self.world = world
        self.attempts = 0

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith(TOKEN_ENDPOINT):
            self.attempts += 1
            await asyncio.sleep(SLOW)
            raise httpx.ConnectTimeout("black-holed", request=request)
        return self.world.harness.idp.handle(request)


def _black_hole(world: RolesWorld) -> BlackHole:
    hole = BlackHole(world)
    runtime = world.harness.runtime
    runtime.settings = make_settings(auth_eligibility_refresh_timeout_seconds=str(TIMEOUT))
    runtime.oidc._transport = httpx.MockTransport(hole)
    return hole


async def _timed(world: RolesWorld) -> tuple[float, list[str]]:
    started = time.monotonic()
    roles = await world.roles()
    return time.monotonic() - started, roles


@pytest.mark.serial
async def test_a_black_holed_idp_costs_one_slow_request_per_session_per_back_off(
    world: RolesWorld,
) -> None:
    """Single flight: one attempt while the others keep the last eligibility, cut off by
    the refresh timeout, not serialised. Inside the back-off window no new attempt and no
    wait; after the back-off exactly one new attempt."""
    await world.login()
    hole = _black_hole(world)
    until_the_refresh_is_due = 2
    world.harness.clock.advance(minutes=until_the_refresh_is_due)

    started = time.monotonic()
    results = await asyncio.gather(*(world.roles() for _ in range(5)))
    elapsed = time.monotonic() - started

    assert all(r == ["analyst_l2", "employee"] for r in results)
    assert hole.attempts == 1
    assert elapsed < TIMEOUT + 1.0

    inside_the_back_off = 10
    world.harness.clock.advance(seconds=inside_the_back_off)
    took, roles = await _timed(world)
    assert (hole.attempts, roles) == (1, ["analyst_l2", "employee"])
    assert took < TIMEOUT

    after_the_back_off = 25
    world.harness.clock.advance(seconds=after_the_back_off)
    await asyncio.gather(*(world.roles() for _ in range(3)))
    assert hole.attempts == 2


@pytest.mark.serial
async def test_a_black_holed_idp_never_blocks_other_sessions(world: RolesWorld) -> None:
    """The first session's refresh hangs; the second session makes its own bounded
    refresh only, never waits for the other's: one attempt per session. ``approver`` is
    opened by hand, since AN-045 no step-up role opens by default."""
    await world.login()
    async with world.second_browser() as other:
        await other.login(MSTEINER)
        await other.work_as("approver")
        hole = _black_hole(world)
        until_both_sessions_are_due = 2
        world.harness.clock.advance(minutes=until_both_sessions_are_due)

        first_session_refresh_hangs = asyncio.ensure_future(world.roles())
        await asyncio.sleep(0.05)
        started = time.monotonic()
        second = await asyncio.gather(*(other.roles() for _ in range(3)))
        elapsed = time.monotonic() - started
        assert await first_session_refresh_hangs == ["analyst_l2", "employee"]

    assert all(r == ["approver"] for r in second)
    assert hole.attempts == 2
    assert elapsed < TIMEOUT + 0.5


async def test_an_unreachable_idp_still_fails_closed_after_the_stale_limit(
    world: RolesWorld,
) -> None:
    """The back-off never stretches the 15 minute limit."""
    await world.login()
    world.harness.idp.down = True
    world.harness.clock.advance(minutes=14, seconds=50)
    assert await world.roles() == ["analyst_l2", "employee"]
    inside_the_back_off_past_the_limit = 20
    world.harness.clock.advance(seconds=inside_the_back_off_past_the_limit)
    assert (await world.client.get("/probe/roles")).status_code == 401


def test_the_demo_switch_alone_never_turns_mfa_off() -> None:
    with pytest.raises(ValidationError):
        make_settings(environment="production", **{"auth_demo_password_only": "true"})


async def test_every_session_sees_the_demo_mode(world: RolesWorld) -> None:
    """Even a session that signed in with TOTP."""
    world.harness.runtime.settings = make_settings(**DEMO_ON)
    await world.login()
    assert (await world.me()).demo_password_only is True


def _user(world: RolesWorld, user_id: str) -> User | None:
    with Session(world.engine) as s:
        return s.get(User, user_id)


async def test_sign_in_and_refresh_sync_the_realm_roles(world: RolesWorld) -> None:
    """Unchanged roles at the next sign-in write no event."""
    await world.login()
    user = _user(world, "rkeller")
    assert user is not None
    assert sorted(user.roles) == ["analyst_l1", "analyst_l2", "employee", "incident_responder"]
    assert user.roles_synced_at == world.harness.clock.now

    async with world.second_browser() as other:
        await other.login()

    world.harness.idp.change_user("rkeller", roles=["employee", "analyst_l1"])
    world.harness.clock.advance(seconds=61)
    assert await world.roles() == ["employee"]
    user = _user(world, "rkeller")
    assert user is not None
    assert sorted(user.roles) == ["analyst_l1", "employee"]

    synced = world.audit("directory.roles_synced")
    assert [r.actor_id for r in synced] == ["vibesoar", "vibesoar"]
    first, removed = (_payload(r.details) for r in synced)
    assert (first["source"], first["rolesRemoved"]) == ("sign_in", [])
    assert removed["source"] == "refresh"
    assert removed["rolesRemoved"] == ["analyst_l2", "incident_responder"]
    assert removed["rolesAdded"] == []


async def test_a_step_up_syncs_and_an_unknown_person_gets_a_directory_row(
    world: RolesWorld,
) -> None:
    await world.login(ADMIN)
    admin = _user(world, "admin1")
    assert admin is not None
    assert (admin.display_name, admin.roles) == ("Platform Admin", ["platform_admin"])

    world.harness.idp.change_user("admin1", roles=["platform_admin", "auditor"])
    await world.step_up()
    admin = _user(world, "admin1")
    assert admin is not None
    assert sorted(admin.roles) == ["auditor", "platform_admin"]
    sources = [_payload(r.details)["source"] for r in world.audit("directory.roles_synced")]
    assert sources == ["sign_in", "step_up"]


async def test_an_older_token_never_overwrites_a_newer_sync(world: RolesWorld) -> None:
    directory = world.harness.runtime.directory
    assert isinstance(directory, DbRoleDirectory)
    now = world.harness.clock.now

    def sync(roles: set[Role], at: timedelta) -> RoleSync:
        return RoleSync("avogel", "A. Vogel", frozenset(roles), now + at, SyncSource.REFRESH, "s")

    assert await directory.sync(sync({Role.EMPLOYEE, Role.SOC_LEAD}, timedelta(0)))
    assert await directory.sync(sync({Role.EMPLOYEE}, timedelta(minutes=2)))
    assert not await directory.sync(sync({Role.EMPLOYEE, Role.SOC_LEAD}, timedelta(minutes=1)))
    user = _user(world, "avogel")
    assert user is not None
    assert user.roles == ["employee"]


async def test_an_audited_cid_read_records_the_readers_roles(world: RolesWorld) -> None:
    await world.login()
    assert (await world.client.post("/probe/cid-read")).status_code == 200
    (record,) = world.audit("activity.read")
    assert _payload(record.details)["actorRoles"] == ["analyst_l2", "employee"]


async def test_a_sweep_expiry_records_the_roles_the_session_still_holds(
    world: RolesWorld,
) -> None:
    await world.login()
    assert (await world.activate("analyst_l1", durationMinutes=15)).status_code == 200
    world.harness.clock.advance(minutes=16)
    async with world.second_browser() as other:
        await other.login(MSTEINER)
        assert (await other.client.get("/api/v1/role-activations")).status_code == 200
    (record,) = [r for r in world.audit("role.expired") if r.actor_id == "vibesoar"]
    assert _payload(record.details)["activeRoles"] == ["analyst_l2"]


async def test_a_skipped_default_role_is_audited(world: RolesWorld) -> None:
    """A default that needs no step-up (``analyst_l2``; since AN-045 a step-up role such
    as ``approver`` is never one) skipped for the auditor active in the other browser."""
    claims = MSTEINER | {"roles": ["analyst_l2", "auditor"], "knots_default_role": "analyst_l2"}
    await world.login(claims)
    assert (await world.client.delete("/api/v1/me/roles/analyst_l2")).status_code == 200
    await world.step_up()
    assert (await world.activate("auditor")).status_code == 200
    async with world.second_browser() as other:
        await other.login(claims)
        assert await other.roles() == []
    (refusal,) = world.audit("role.activation_refused")
    assert refusal.outcome == "denied"
    payload = _payload(refusal.details)
    assert (payload["role"], payload["reason"]) == ("analyst_l2", "default_conflict")


async def test_a_justification_with_client_data_is_audited(world: RolesWorld) -> None:
    await world.login()
    refused = await world.activate("analyst_l1", justification="Client CH93 0076 2011 6238 5295 7")
    assert refused.json()["details"]["reason"] == "possible_client_data"
    (refusal,) = world.audit("role.activation_refused")
    payload = _payload(refusal.details)
    assert (refusal.outcome, payload["reason"]) == ("denied", "possible_client_data")
    assert "CH93" not in str(refusal.details)


_INSERT = (
    "INSERT INTO role_activations (user_id, role, session_id, reason, started_at, "
    "expires_at, justification, ended_at, end_reason) VALUES ('rkeller', 'auditor', "
    "gen_random_uuid(), 'requested', {start}, {end}, 'forged', {ended}, {reason})"
)


@pytest.mark.parametrize(
    ("start", "end", "ended", "reason"),
    [
        pytest.param("now()", "now() + interval '10 years'", "NULL", "NULL", id="a 10 year box"),
        pytest.param(
            "now() + interval '1 day'", "now() + interval '2 days'", "NULL", "NULL", id="future"
        ),
        ("now() - interval '2 hours'", "now()", "now() - interval '1 hour'", "'deactivated'"),
    ],
)
async def test_app_rw_cannot_forge_a_time_box(
    world: RolesWorld, start: str, end: str, ended: str, reason: str
) -> None:
    with Session(world.engine) as s, s.begin():
        s.execute(text("SET LOCAL ROLE app_rw"))
        with pytest.raises(DBAPIError), s.begin_nested():
            s.execute(text(_INSERT.format(start=start, end=end, ended=ended, reason=reason)))


_CLOSE = "UPDATE role_activations SET ended_at = {ended}, end_reason = {reason} WHERE id = :id"


@pytest.mark.parametrize(
    ("ended", "reason"),
    [
        pytest.param("now() + interval '1 hour'", "'deactivated'", id="ends in the future"),
        pytest.param(
            "expires_at - interval '1 minute'", "'expired'", id="expired before its expiry"
        ),
        pytest.param(
            "expires_at + interval '1 minute'", "'session_ended'", id="ended after its expiry"
        ),
    ],
)
async def test_app_rw_cannot_close_with_a_false_end(
    world: RolesWorld, ended: str, reason: str
) -> None:
    with Session(world.engine) as s, s.begin():
        s.execute(text("SET LOCAL ROLE app_rw"))
        row_id = s.scalar(
            text(
                "INSERT INTO role_activations (user_id, role, session_id, reason, started_at, "
                "expires_at, justification) VALUES ('rkeller', 'auditor', gen_random_uuid(), "
                "'requested', now() - interval '1 hour', now() + interval '1 hour', 'probe') "
                "RETURNING id"
            )
        )
        with pytest.raises(DBAPIError), s.begin_nested():
            s.execute(text(_CLOSE.format(ended=ended, reason=reason)), {"id": row_id})
        s.execute(
            text(
                "UPDATE role_activations SET ended_at = now(), end_reason = 'deactivated' "
                "WHERE justification = 'probe'"
            )
        )
        closed = s.scalar(
            text("SELECT end_reason FROM role_activations WHERE justification = 'probe'")
        )
        assert closed == "deactivated"


async def test_a_late_request_with_the_old_cookie_keeps_the_new_one(world: RolesWorld) -> None:
    """The old cookie stays dead (RA-5) but is not cleared; after the grace period an
    unknown cookie is cleared again."""
    await world.login()
    old = world.harness.session_cookie()
    await world.step_up()
    new = world.harness.session_cookie()
    assert old
    assert new
    assert old != new

    late = await world.client.get(
        "/probe/roles", headers={"cookie": f"__Host-vibesoar_session={old}"}
    )
    assert late.status_code == 401
    assert "set-cookie" not in late.headers
    assert await world.roles() == ["analyst_l2", "employee"]

    past_the_grace_period = 3
    world.harness.clock.advance(minutes=past_the_grace_period)
    stale = await world.client.get(
        "/probe/roles", headers={"cookie": f"__Host-vibesoar_session={old}"}
    )
    assert "max-age=0" in stale.headers.get("set-cookie", "").lower()


def test_offline_access_is_refused() -> None:
    with pytest.raises(ValidationError, match="offline_access"):
        make_settings(oidc_scopes="openid profile offline_access")


@pytest.mark.parametrize(
    ("variable", "values"),
    [
        ("VIBESOAR_AUTH_MFA_AMR_VALUES", '["otp", "pwd"]'),
        ("VIBESOAR_AUTH_MFA_AMR_VALUES", '["kba"]'),
        ("VIBESOAR_AUTH_MFA_ACR_VALUES", '["mfa", "1"]'),
    ],
)
def test_a_single_factor_never_counts_as_mfa(
    monkeypatch: pytest.MonkeyPatch, variable: str, values: str
) -> None:
    """RR-2: listing ``pwd`` as a second factor would bypass the guarded demo switch."""
    monkeypatch.setenv(variable, values)
    with pytest.raises(ValidationError, match="not a second factor"):
        AuthSettings(_env_file=None)
