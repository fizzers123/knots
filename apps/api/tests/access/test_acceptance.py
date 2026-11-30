"""The three acceptance criteria of VS-026, end to end through the API and the mocks."""

from datetime import timedelta

import httpx
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.access.revocation import sweep
from vibesoar_api.access.runtime import AccessRuntime
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.enums import ApprovalSubjectType
from vibesoar_db.models import AccessSession, Approval

from .conftest import (
    FILE_SERVER,
    INCIDENT,
    LAPTOP,
    LAPTOP_2,
    NOW,
    UNLINKED,
    Caller,
    isolate,
    session_row,
)
from .helpers import connect, decide, events_of


async def test_fs_zh01_needs_no_typed_justification_but_step_up(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
    suite: MockSuite,
) -> None:
    """A domain account is tier 0: two different approvers."""
    caller.use("avogel", step_up=False)
    response = await connect(client, INCIDENT, FILE_SERVER)
    assert response.status_code == 401
    assert response.json()["code"] == "step_up_required"
    assert response.json()["details"]["stepUpUrl"] == "/api/v1/auth/step-up"
    assert await session.scalar(select(func.count()).select_from(AccessSession)) == 0

    caller.use("avogel")
    typed = await connect(client, INCIDENT, FILE_SERVER, justification="I need it")
    assert typed.status_code == 422, "the contract has no justification field"

    response = await connect(client, INCIDENT, FILE_SERVER)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "waiting_for_approval"
    assert (body["role"], body["method"], body["pamProvider"], body["account"]) == (
        "domain_admin",
        "rdp_via_pam",
        "cyberark",
        "adm-avogel",
    )
    [requested] = await events_of(session, body["id"])
    assert requested.payload["justification"] == "ticket"
    assert requested.payload["reason"] == "role_not_allowlisted"
    assert suite.cyberark.checked_out == {}, "nothing happens at the PAM before approval"

    row = await decide(app, session, runtime, caller, body["id"])
    assert row.status.value == "waiting_for_approval"
    assert suite.cyberark.checked_out == {}
    row = await decide(app, session, runtime, caller, body["id"], approver="msteiner")
    assert row.status.value == "active"
    [checkout] = suite.cyberark.checked_out.values()
    assert checkout["ticketId"] == INCIDENT
    assert str(checkout["reason"]).startswith(f"KNOTS {INCIDENT} (incident, high, contained)")
    [live] = suite.cyberark.sessions.values()
    assert live["ticketId"] == INCIDENT
    assert live["connectionComponentId"] == "PSM-RDP"
    assert row.recording_ref == live["recordingRef"]


async def test_device_not_linked_to_the_ticket_requires_an_approver(
    client: httpx.AsyncClient, session: AsyncSession, suite: MockSuite
) -> None:
    """LAPTOP-ZH-0412 is linked to SEC-INC-48213 by KNOTS: auto-approved, flagged. The same
    device from an incident it is not linked to, and an isolated device not linked to
    SEC-INC-48213 at all, wait for an approver."""
    linked = await connect(client, INCIDENT, LAPTOP)
    assert linked.status_code == 201, linked.text
    assert linked.json()["status"] == "active"
    assert linked.json()["method"] == "edr_live_response"
    assert linked.json()["reviewRequired"] is True
    [assignment] = suite.entra_pim.active.values()
    assert assignment["directoryScopeId"] == f"/devices/{demo.LAPTOP_MDE_ID}", (
        "the PIM role is scoped to exactly this device"
    )
    [requested, *_] = await events_of(session, linked.json()["id"])
    assert requested.payload["reviewRequired"] is True

    other = await connect(client, UNLINKED, LAPTOP)
    assert other.status_code == 201, other.text
    assert other.json()["status"] == "waiting_for_approval"
    [requested] = await events_of(session, other.json()["id"])
    assert requested.payload["reason"] == "target_not_linked"
    approval = await session.scalar(
        select(Approval).where(
            Approval.subject_type == ApprovalSubjectType.ACCESS_SESSION,
            Approval.subject_id == other.json()["id"],
        )
    )
    assert approval is not None
    assert approval.decision is None
    assert approval.requested_by == "avogel"

    isolate(suite, LAPTOP_2)
    unlinked = await connect(client, INCIDENT, LAPTOP_2)
    assert unlinked.status_code == 201, unlinked.text
    assert unlinked.json()["status"] == "waiting_for_approval"
    assert list(suite.entra_pim.active) == [("avogel", "security-operator")], (
        "only the auto-approved session activated a role"
    )


async def test_resolving_the_ticket_ends_all_its_sessions_within_one_minute(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
    suite: MockSuite,
) -> None:
    """The loop sweeps at least every 30 seconds; one sweep is enough."""
    edr = (await connect(client, INCIDENT, LAPTOP)).json()
    rdp = (await connect(client, INCIDENT, FILE_SERVER)).json()
    await decide(app, session, runtime, caller, rdp["id"])
    await decide(app, session, runtime, caller, rdp["id"], approver="msteiner")
    isolate(suite, LAPTOP_2)
    waiting = (await connect(client, INCIDENT, LAPTOP_2)).json()
    assert [edr["status"], waiting["status"]] == ["active", "waiting_for_approval"]
    assert suite.entra_pim.active
    assert suite.cyberark.checked_out

    for state in ("eradication", "recovery", "resolved"):
        response = await client.post(f"/tickets/{INCIDENT}/transitions", json={"toState": state})
        assert response.status_code == 200, response.text

    assert runtime.settings.sweep_interval_seconds <= 30
    one_sweep_later = NOW + timedelta(seconds=runtime.settings.sweep_interval_seconds)
    assert await sweep(runtime, one_sweep_later) == 3
    for item in (edr, rdp, waiting):
        row = await session_row(session, item["id"])
        assert row.status.value == "ended"
        assert row.end_reason is not None
        assert row.end_reason.value == "ticket_resolved"
        assert row.ended_at is not None
        assert row.ended_at - NOW <= timedelta(minutes=1)
    assert suite.entra_pim.active == {}
    assert suite.cyberark.checked_out == {}
    assert not any(s["isLive"] for s in suite.cyberark.sessions.values())

    listed = await client.get(f"/tickets/{INCIDENT}/access-sessions")
    assert listed.status_code == 200
    assert {s["endReason"] for s in listed.json()} == {"ticket_resolved"}
