"""Approve, extend, end, list and automatic revocation."""

import asyncio
import logging
from datetime import timedelta

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.access.pam import PamGateway
from vibesoar_api.access.revocation import install_loop, run_forever, sweep
from vibesoar_api.access.runtime import AccessRuntime, LazyRegistry, attach_runtime, fixed
from vibesoar_api.access.settings import AccessSettings
from vibesoar_api.authz import apply_system_row_security
from vibesoar_connector_sdk import Connector
from vibesoar_connectors_mock import FailureMode
from vibesoar_connectors_mock.base import ActionOutcome
from vibesoar_connectors_mock.cyberark import CheckoutParams, CyberArkMock
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.enums import (
    AccessEndReason,
    AccessSessionStatus,
    ApprovalDecision,
    Priority,
)
from vibesoar_db.models import AccessSession, Approval, OutboxEvent, Ticket

from .conftest import (
    FILE_SERVER,
    INCIDENT,
    LAPTOP,
    LAPTOP_2,
    NOW,
    UNLINKED,
    Caller,
    Db,
    isolate,
    session_row,
)
from .helpers import as_knots_writers, connect, decide, decide_error, events_of


async def _active_edr(client: httpx.AsyncClient) -> dict[str, str]:
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.status_code == 201, response.text
    assert response.json()["status"] == "active"
    body: dict[str, str] = response.json()
    return body


async def _active_rdp(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
) -> dict[str, str]:
    response = await connect(client, INCIDENT, FILE_SERVER)
    assert response.status_code == 201, response.text
    await decide(app, session, runtime, caller, response.json()["id"])
    row = await decide(app, session, runtime, caller, response.json()["id"], approver="msteiner")
    assert row.status.value == "active"
    body: dict[str, str] = response.json()
    return body


async def _set_ticket(session: AsyncSession, ticket_id: str, **values: object) -> None:
    await apply_system_row_security(session)
    await session.execute(update(Ticket).where(Ticket.id == ticket_id).values(**values))


async def test_reject_ends_the_request_without_touching_the_pam(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
    suite: MockSuite,
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    row = await decide(app, session, runtime, caller, waiting["id"], ApprovalDecision.REJECT)
    assert row.status.value == "rejected"
    assert row.ended_at is not None
    assert suite.cyberark.checked_out == {}
    approval = await session.scalar(
        select(Approval).where(Approval.subject_id == waiting["id"]).order_by(Approval.step)
    )
    assert approval is not None
    assert (approval.approver_id, approval.decision) == ("pfrei", ApprovalDecision.REJECT)
    error = await decide_error(app, session, runtime, caller, waiting["id"])
    assert error.status == 409


@pytest.mark.parametrize("approver", ["avogel", "bfrei", "aweber"])
async def test_only_approvers_decide_and_others_get_404(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
    approver: str,
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    error = await decide_error(app, session, runtime, caller, waiting["id"], approver=approver)
    unknown = await decide_error(
        app, session, runtime, caller, "00000000-0000-4000-8000-000000000000", approver=approver
    )
    assert (
        (error.status, error.message)
        == (unknown.status, unknown.message)
        == (
            404,
            "Access session not found",
        )
    )


async def test_approver_needs_step_up(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    error = await decide_error(app, session, runtime, caller, waiting["id"], step_up=False)
    assert error.status == 401


async def test_approval_expires(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    late = NOW + timedelta(minutes=runtime.settings.approval_timeout_minutes + 1)
    error = await decide_error(app, session, runtime, caller, waiting["id"], now=late)
    assert error.details["reason"] == "approval_expired"


async def test_no_approval_after_the_ticket_closed(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    await _set_ticket(session, INCIDENT, state="resolved")
    error = await decide_error(app, session, runtime, caller, waiting["id"])
    assert error.details["reason"] == "ticket_not_open"


async def test_approved_session_uses_the_requested_duration(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER, minutes=90)).json()
    later = NOW + timedelta(minutes=5)
    await decide(app, session, runtime, caller, waiting["id"], now=later)
    row = await decide(app, session, runtime, caller, waiting["id"], approver="msteiner", now=later)
    assert row.started_at == later
    assert row.expires_at == later + timedelta(minutes=90)
    kinds = [e.event_type for e in await events_of(session, waiting["id"])]
    assert kinds == [
        "access_session.requested",
        "access_session.approved",
        "access_session.approved",
        "access_session.account_checked_out",
        "access_session.started",
    ]


LEAKED = "Vault-Pw-7f3c2a91"


class LeakyCyberArk(CyberArkMock):
    """A misbehaving PAM that returns the password with the check-out."""

    def _checkout(self, params: CheckoutParams, dry_run: bool) -> ActionOutcome:
        outcome = super()._checkout(params, dry_run)
        return ActionOutcome(outcome.message, {**outcome.data, "password": LEAKED})


async def test_a_credential_returned_by_the_pam_is_never_kept(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
    suite: MockSuite,
    caplog: pytest.LogCaptureFixture,
) -> None:
    leaky = LeakyCyberArk()
    mocks: list[Connector] = [suite.defender_endpoint, suite.entra_pim, leaky]
    runtime.gateway = PamGateway(LazyRegistry([fixed(c) for c in mocks]))
    caplog.set_level(logging.DEBUG)
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    await decide(app, session, runtime, caller, waiting["id"])
    error = await decide_error(app, session, runtime, caller, waiting["id"], approver="msteiner")
    assert (error.status, error.details["step"]) == (409, "account_checkout")

    assert leaky.checked_out == {}, "checked in again so the vault rotates the password"
    row = await session_row(session, waiting["id"])
    assert row.status.value == "ended"
    texts = [str(e.payload) for e in await session.scalars(select(OutboxEvent))]
    texts += [str(vars(row)), error.message, str(error.details), caplog.text]
    assert all(LEAKED not in t for t in texts)
    failed = [
        e for e in await events_of(session, waiting["id"]) if e.event_type.endswith(".failed")
    ]
    assert failed[0].payload["errorType"] == "credential_exposed"


async def test_responses_never_carry_pam_data(client: httpx.AsyncClient) -> None:
    body = await _active_edr(client)
    assert set(body) == {
        "id",
        "ticketId",
        "targetEntityId",
        "role",
        "pamProvider",
        "account",
        "method",
        "status",
        "startedAt",
        "expiresAt",
        "endedAt",
        "endReason",
        "recordingRef",
        "reviewRequired",
        "reviewedBy",
        "createdAt",
    }


async def test_extend_counts_against_the_four_hour_maximum(
    client: httpx.AsyncClient, session: AsyncSession, suite: MockSuite
) -> None:
    edr = await _active_edr(client)
    response = await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 120})
    assert response.status_code == 200, response.text
    row = await session_row(session, edr["id"])
    assert row.expires_at == NOW + timedelta(minutes=180)
    assert "endDateTime" in suite.entra_pim.active[("avogel", "security-operator")]
    too_far = await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 61})
    assert too_far.status_code == 409
    assert too_far.json()["details"]["reason"] == "exceeds_maximum"
    exact = await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 60})
    assert exact.status_code == 200
    assert exact.json()["expiresAt"].startswith((NOW + timedelta(minutes=240)).isoformat()[:19])
    [extended, _] = [
        e for e in await events_of(session, edr["id"]) if e.event_type.endswith("extended")
    ]
    assert extended.payload["minutes"] == 120


async def test_only_the_requester_extends(client: httpx.AsyncClient, caller: Caller) -> None:
    edr = await _active_edr(client)
    caller.use("bfrei")
    response = await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 30})
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "not_requester"


async def test_extend_needs_step_up(client: httpx.AsyncClient, caller: Caller) -> None:
    edr = await _active_edr(client)
    caller.use("avogel", step_up=False)
    response = await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 30})
    assert response.status_code == 401


async def test_extend_rechecks_the_assignment(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    edr = await _active_edr(client)
    await _set_ticket(session, INCIDENT, assignee_id="bfrei")
    response = await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 30})
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "not_extendable"


async def test_extend_of_an_auto_approved_session_reevaluates_the_policy(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    edr = await _active_edr(client)
    await as_knots_writers(session)
    session.add(
        OutboxEvent(
            event_type="ticket.updated",
            aggregate_type="ticket",
            aggregate_id=INCIDENT,
            actor_id="rkeller",
            payload={"ticketId": INCIDENT, "priority": "medium"},
        )
    )
    await _set_ticket(session, INCIDENT, priority=Priority.MEDIUM)
    response = await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 30})
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "needs_new_approval"


async def test_an_approved_session_is_not_extended_beyond_the_approved_duration(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
    suite: MockSuite,
) -> None:
    """Review M3: the approvers approved 60 minutes, not more."""
    rdp = await _active_rdp(app, client, caller, session, runtime)
    [before] = suite.cyberark.checked_out.values()
    response = await client.post(f"/access-sessions/{rdp['id']}/extend", json={"minutes": 30})
    assert response.status_code == 409
    assert response.json()["details"] == {"reason": "needs_new_approval", "approvedMinutes": 60}
    [after] = suite.cyberark.checked_out.values()
    assert after == before, "the check-out was not renewed"
    assert (await session_row(session, rdp["id"])).expires_at == NOW + timedelta(minutes=60)


async def test_ended_or_expired_sessions_cannot_be_extended(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    edr = await _active_edr(client)
    caller.now = NOW + timedelta(minutes=61)
    expired = await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 30})
    assert expired.json()["details"]["reason"] == "not_active"
    caller.now = NOW
    assert (await client.post(f"/access-sessions/{edr['id']}/end")).status_code == 200
    ended = await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 30})
    assert ended.status_code == 409


async def test_unknown_session_is_404(client: httpx.AsyncClient) -> None:
    unknown = "00000000-0000-4000-8000-000000000000"
    assert (await client.post(f"/access-sessions/{unknown}/end")).status_code == 404
    assert (
        await client.post(f"/access-sessions/{unknown}/extend", json={"minutes": 30})
    ).status_code == 404
    assert (await client.post("/access-sessions/not-a-uuid/end")).status_code == 422


async def test_requester_ends_and_the_role_is_deactivated(
    client: httpx.AsyncClient, session: AsyncSession, suite: MockSuite
) -> None:
    edr = await _active_edr(client)
    response = await client.post(f"/access-sessions/{edr['id']}/end")
    assert response.status_code == 200
    assert (response.json()["status"], response.json()["endReason"]) == ("ended", "user_ended")
    assert suite.entra_pim.active == {}
    [ended] = [e for e in await events_of(session, edr["id"]) if e.event_type.endswith(".ended")]
    assert ended.payload["pamCleanup"] == {"roleDeactivation": "ok", "roleCheck": "ok"}
    again = await client.post(f"/access-sessions/{edr['id']}/end")
    assert again.status_code == 409


@pytest.mark.parametrize("name", ["bfrei", "msteiner"])
async def test_team_members_and_approvers_revoke(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
    suite: MockSuite,
    name: str,
) -> None:
    """Approvers read the ticket only while something on it waits for them."""
    rdp = await _active_rdp(app, client, caller, session, runtime)
    caller.use(name)
    if name == "msteiner":
        await _set_ticket(session, INCIDENT, assignment_group_id="ciso-office")
    response = await client.post(f"/access-sessions/{rdp['id']}/end")
    assert response.status_code == 200, response.text
    assert response.json()["endReason"] == "revoked"
    assert suite.cyberark.checked_out == {}
    assert not any(s["isLive"] for s in suite.cyberark.sessions.values())


@pytest.mark.parametrize(("name", "status"), [("aweber", 403), ("lmeier", 404), ("tadmin", 404)])
async def test_others_cannot_end(
    client: httpx.AsyncClient, caller: Caller, name: str, status: int
) -> None:
    edr = await _active_edr(client)
    caller.use(name)
    assert (await client.post(f"/access-sessions/{edr['id']}/end")).status_code == status


async def test_ending_a_waiting_request_calls_no_pam(
    client: httpx.AsyncClient, suite: MockSuite
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    response = await client.post(f"/access-sessions/{waiting['id']}/end")
    assert response.json()["status"] == "ended"
    assert suite.cyberark.sessions == {}


async def test_list_is_audited_per_session(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    edr = await _active_edr(client)
    caller.use("aweber")
    response = await client.get(f"/tickets/{INCIDENT}/access-sessions")
    assert response.status_code == 200
    assert [s["id"] for s in response.json()] == [edr["id"]]
    reads = list(
        await session.scalars(
            select(OutboxEvent).where(OutboxEvent.event_type == "access_session.read")
        )
    )
    assert [(r.aggregate_id, r.actor_id) for r in reads] == [(edr["id"], "aweber")]
    caller.use("lmeier")
    assert (await client.get(f"/tickets/{INCIDENT}/access-sessions")).status_code == 404
    caller.use("avogel")
    assert (await client.get(f"/tickets/{UNLINKED}/access-sessions")).json() == []


async def test_sweep_ends_expired_sessions(
    client: httpx.AsyncClient, session: AsyncSession, runtime: AccessRuntime, suite: MockSuite
) -> None:
    edr = await _active_edr(client)
    assert await sweep(runtime, NOW + timedelta(minutes=59)) == 0
    assert await sweep(runtime, NOW + timedelta(minutes=60)) == 1
    row = await session_row(session, edr["id"])
    assert row.end_reason is not None
    assert row.end_reason.value == "expired"
    assert suite.entra_pim.active == {}
    [ended] = [e for e in await events_of(session, edr["id"]) if e.event_type.endswith(".ended")]
    assert ended.actor_id is None


async def test_sweep_expires_unanswered_requests(
    client: httpx.AsyncClient, session: AsyncSession, runtime: AccessRuntime
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    timeout = timedelta(minutes=runtime.settings.approval_timeout_minutes)
    assert await sweep(runtime, NOW + timeout - timedelta(minutes=1)) == 0
    assert await sweep(runtime, NOW + timeout + timedelta(minutes=1)) == 1
    assert (await session_row(session, waiting["id"])).status.value == "ended"


async def test_sweep_cleans_up_sessions_stuck_in_activation(
    client: httpx.AsyncClient, session: AsyncSession, runtime: AccessRuntime, suite: MockSuite
) -> None:
    """The API process dies after the PIM activated the role but before it answered.

    AN-069: an unhandled error is logged once and answered with the generic 500; it no longer
    reaches the server (or the test client).
    """

    class Crashing(PamGateway):
        async def activate_role(
            self,
            *,
            user_id: str,
            pim_role: str,
            ticket_id: str,
            justification: str,
            minutes: int,
            scope: str | None,
            key: str,
        ) -> None:
            await super().activate_role(
                user_id=user_id,
                pim_role=pim_role,
                ticket_id=ticket_id,
                justification=justification,
                minutes=minutes,
                scope=scope,
                key=key,
            )
            raise RuntimeError("process killed")

    runtime.gateway = Crashing(runtime.gateway.registry)
    crashed = await connect(client, INCIDENT, LAPTOP)
    assert crashed.status_code == 500, crashed.text
    [row] = list(await session.scalars(select(AccessSession)))
    assert row.status is AccessSessionStatus.ACTIVATING, "the record survived the crash"
    assert suite.entra_pim.active, "the orphaned role is active at the PIM"
    grace = timedelta(minutes=runtime.settings.activation_grace_minutes)
    assert await sweep(runtime, NOW + grace - timedelta(seconds=1)) == 0
    assert await sweep(runtime, NOW + grace) == 1
    ended = await session_row(session, str(row.id))
    assert ended.end_reason is not None
    assert ended.end_reason.value == "failed"
    assert ended.ended_at is not None
    assert suite.entra_pim.active == {}, "the orphaned role is deactivated"


async def test_a_pam_outage_keeps_the_session_revocation_pending_until_confirmed(
    client: httpx.AsyncClient, session: AsyncSession, runtime: AccessRuntime, suite: MockSuite
) -> None:
    """Review M2: never ended while the PAM has not confirmed the cleanup."""
    edr = await _active_edr(client)
    suite.entra_pim.inject_failure(FailureMode.UNREACHABLE)
    assert await sweep(runtime, NOW + timedelta(hours=1)) == 1
    row = await session_row(session, edr["id"])
    assert (row.ended_at, row.end_reason) == (None, AccessEndReason.EXPIRED)
    [alert] = [e for e in await events_of(session, edr["id"]) if e.event_type.endswith("pending")]
    assert alert.payload["alert"] is True
    assert alert.payload["pamCleanup"] == {
        "roleDeactivation": "ConnectorUnavailableError",
        "roleCheck": "ConnectorUnavailableError",
    }
    listed = (await client.get(f"/tickets/{INCIDENT}/access-sessions")).json()
    assert (listed[0]["endReason"], listed[0]["endedAt"]) == ("expired", None)
    extend = await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 15})
    assert extend.json()["details"]["reason"] == "not_active"

    still_down = NOW + timedelta(hours=1, seconds=15)
    assert await sweep(runtime, still_down) == 1
    kinds = [e.event_type for e in await events_of(session, edr["id"])]
    assert kinds.count("access_session.revocation_pending") == 1, "one alert, not one per retry"
    assert "access_session.ended" not in kinds

    suite.entra_pim.clear_failure()
    assert await sweep(runtime, NOW + timedelta(hours=1, seconds=30)) == 1
    row = await session_row(session, edr["id"])
    assert row.ended_at is not None
    assert row.status.value == "ended"
    assert suite.entra_pim.active == {}


async def test_the_requester_cannot_end_what_the_pam_still_holds(
    client: httpx.AsyncClient, session: AsyncSession, suite: MockSuite
) -> None:
    edr = await _active_edr(client)
    suite.entra_pim.inject_failure(FailureMode.SERVER_ERROR, operations=frozenset({"execute"}))
    response = await client.post(f"/access-sessions/{edr['id']}/end")
    assert response.status_code == 200
    body = response.json()
    assert (body["status"], body["endReason"], body["endedAt"]) == ("active", "user_ended", None)
    suite.entra_pim.clear_failure()
    retry = await client.post(f"/access-sessions/{edr['id']}/end")
    assert retry.json()["status"] == "ended"
    assert suite.entra_pim.active == {}


async def test_the_loop_revokes_a_resolved_ticket_without_a_request(
    client: httpx.AsyncClient,
    db: Db,
    session: AsyncSession,
    runtime: AccessRuntime,
    suite: MockSuite,
) -> None:
    isolate(suite, LAPTOP_2)
    edr = await _active_edr(client)
    await _set_ticket(session, INCIDENT, state="resolved")
    sweeps: list[int] = []

    def counting_session() -> AsyncSession:
        sweeps.append(1)
        return db.new_session()

    loop_runtime = AccessRuntime(
        settings=AccessSettings(sweep_interval_seconds=0.05),
        gateway=runtime.gateway,
        sessions=counting_session,
        clock=lambda: NOW + timedelta(seconds=30),
    )
    stop = asyncio.Event()
    task = asyncio.create_task(run_forever(loop_runtime, stop))
    for _ in range(200):
        if len(sweeps) >= 2:
            break
        await asyncio.sleep(0.01)
    stop.set()
    await task
    row = await session_row(session, edr["id"])
    assert row.end_reason is not None
    assert row.end_reason.value == "ticket_resolved"
    assert row.ended_at is not None
    assert row.ended_at - NOW < timedelta(minutes=1)
    assert suite.entra_pim.active == {}


async def test_setup_runs_the_loop_with_the_app_lifespan(runtime: AccessRuntime) -> None:
    """The loop survives a database that is down, and installing it twice runs one loop."""
    app = FastAPI()
    calls: list[int] = []

    def sessions() -> AsyncSession:
        calls.append(1)
        raise RuntimeError("database down")

    attach_runtime(
        app,
        AccessRuntime(
            settings=AccessSettings(sweep_interval_seconds=0.01),
            gateway=runtime.gateway,
            sessions=sessions,
        ),
    )
    install_loop(app)
    install_loop(app)
    async with app.router.lifespan_context(app):
        for _ in range(100):
            if len(calls) >= 3:
                break
            await asyncio.sleep(0.01)
    assert len(calls) >= 3
    settled = len(calls)
    await asyncio.sleep(0.05)
    assert len(calls) == settled, "the loop stops with the app"


async def test_the_loop_can_be_turned_off(runtime: AccessRuntime) -> None:
    app = FastAPI()
    calls: list[int] = []

    def sessions() -> AsyncSession:
        calls.append(1)
        raise RuntimeError("unused")

    attach_runtime(
        app,
        AccessRuntime(
            settings=AccessSettings(sweep_interval_seconds=0.01, revocation_loop=False),
            gateway=runtime.gateway,
            sessions=sessions,
        ),
    )
    install_loop(app)
    async with app.router.lifespan_context(app):
        await asyncio.sleep(0.05)
    assert calls == []
