"""Negative tests for the VS-026 security review findings (H1, H2, M1, M4 to M6, LOW).

The tests follow the findings in this order:

- H1: activations are scoped to the target;
- H2: a ticket resolved before the PIM answered leaves nothing active;
- M1: PSM sessions are found by account and requester, not only by reference;
- M4: every sweep re-checks the entitlement;
- M5: after-the-fact review;
- M6: every refusal is audited;
- LOW.
"""

from datetime import timedelta
from uuid import UUID

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.access import service
from vibesoar_api.access.pam import EdrDevice, PamGateway, VaultAccount
from vibesoar_api.access.revocation import sweep
from vibesoar_api.access.runtime import AccessRuntime, LazyRegistry, RateLimiter, fixed
from vibesoar_api.access.targets import JitRole, TargetError, plan_access
from vibesoar_api.authz import apply_row_security, apply_system_row_security
from vibesoar_api.kernel.errors import ApiError
from vibesoar_connector_sdk import Connector
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.enums import Classification, Priority
from vibesoar_db.models import AccessSession, GroupMember, OutboxEvent, Ticket, User
from vibesoar_db.rls import end_kept_scope

from .conftest import (
    FILE_SERVER,
    INCIDENT,
    LAPTOP,
    NOW,
    UNLINKED,
    Caller,
    ScopedPim,
    TenantWidePim,
    isolate,
    link,
    outbox_count,
    outbox_since,
    session_row,
)
from .helpers import connect, decide, decide_error, events_of, fake_request


async def _set_ticket(session: AsyncSession, ticket_id: str, **values: object) -> None:
    await apply_system_row_security(session)
    await session.execute(update(Ticket).where(Ticket.id == ticket_id).values(**values))
    await session.commit()


def _with_pim(runtime: AccessRuntime, suite: MockSuite, pim: Connector) -> None:
    mocks: list[Connector] = [suite.defender_endpoint, pim, suite.cyberark]
    runtime.gateway = PamGateway(LazyRegistry([fixed(c) for c in mocks]))


async def test_unscoped_pim_is_never_auto_approved(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
    suite: MockSuite,
) -> None:
    """A PIM that can only activate tenant-wide: an approver must decide."""
    tenant_wide = TenantWidePim()
    _with_pim(runtime, suite, tenant_wide)
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.json()["status"] == "waiting_for_approval"
    [requested] = await events_of(session, response.json()["id"])
    assert requested.payload["reason"] == "unscoped_activation"
    assert tenant_wide.active == {}
    row = await decide(app, session, runtime, caller, response.json()["id"])
    assert row.status.value == "active"
    activated = [
        e for e in await events_of(session, str(row.id)) if e.event_type.endswith("activated")
    ]
    assert activated[0].payload["pimScope"] == "tenant", "the approver's decision is recorded"


async def test_the_pim_scope_is_exactly_the_target_device(
    client: httpx.AsyncClient, session: AsyncSession, suite: MockSuite
) -> None:
    """The other isolated device is a different scope: it needs its own session."""
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.json()["status"] == "active"
    [(key, assignment)] = suite.entra_pim.active.items()
    assert key == ("avogel", "security-operator")
    assert assignment["directoryScopeId"] == f"/devices/{demo.LAPTOP_MDE_ID}"
    assert assignment["directoryScopeId"] != f"/devices/{demo.FILE_SERVER_MDE_ID}"


async def test_a_pim_that_drops_the_scope_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, suite: MockSuite
) -> None:
    pim = suite.entra_pim
    assert isinstance(pim, ScopedPim)
    pim.ignore_scope = True
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.status_code == 409
    assert response.json()["details"]["step"] == "role_activation"
    [failed] = [
        e
        for e in await events_of(session, response.json()["details"]["sessionId"])
        if e.event_type.endswith(".failed")
    ]
    assert failed.payload["errorType"] == "scope_not_applied"
    assert pim.active == {}, "the tenant-wide assignment is removed again"


async def test_isolated_servers_use_their_own_role_that_is_never_auto_approved(
    client: httpx.AsyncClient, session: AsyncSession, suite: MockSuite
) -> None:
    isolate(suite, FILE_SERVER)
    response = await connect(client, INCIDENT, FILE_SERVER)
    assert response.status_code == 201
    body = response.json()
    assert (body["role"], body["status"]) == ("server_live_response", "waiting_for_approval")
    [requested] = await events_of(session, body["id"])
    assert requested.payload["reason"] == "role_not_allowlisted"
    assert requested.payload["pimScope"] == f"/devices/{demo.FILE_SERVER_MDE_ID}"


class _Racing(PamGateway):
    """The reviewer's proof: the ticket is resolved and swept while PIM is in flight."""

    def __init__(self, base: PamGateway, session: AsyncSession, runtime: AccessRuntime) -> None:
        super().__init__(base.registry)
        self.session = session
        self.runtime = runtime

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
        await apply_system_row_security(self.session)
        await self.session.execute(
            update(Ticket).where(Ticket.id == ticket_id).values(state="resolved")
        )
        assert await sweep(self.runtime, NOW) == 1
        await super().activate_role(
            user_id=user_id,
            pim_role=pim_role,
            ticket_id=ticket_id,
            justification=justification,
            minutes=minutes,
            scope=scope,
            key=key,
        )


async def test_revoked_before_pim_lands(
    client: httpx.AsyncClient, runtime: AccessRuntime, session: AsyncSession, suite: MockSuite
) -> None:
    runtime.gateway = _Racing(runtime.gateway, session, runtime)
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "session_revoked"
    [row] = list(await session.scalars(select(AccessSession)))
    assert row.status.value == "ended"
    assert row.end_reason is not None
    assert row.end_reason.value == "ticket_resolved"
    assert suite.entra_pim.active == {}


async def test_pending_provisioning_counts_as_not_done(
    client: httpx.AsyncClient, session: AsyncSession, suite: MockSuite
) -> None:
    pim = suite.entra_pim
    assert isinstance(pim, ScopedPim)
    pim.pending = True
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.status_code == 409
    assert response.json()["details"]["step"] == "role_activation"
    assert pim.active == {}, "the pending assignment was cancelled and verified gone"
    row = await session_row(session, str(response.json()["details"]["sessionId"]))
    assert row.status.value == "ended"


async def test_deprovision_uses_a_fresh_key_per_attempt(
    client: httpx.AsyncClient, session: AsyncSession, runtime: AccessRuntime, suite: MockSuite
) -> None:
    edr = await connect(client, INCIDENT, LAPTOP)
    row = await session_row(session, edr.json()["id"])
    await service.deprovision(session, runtime.gateway, row, "first")
    suite.entra_pim.active[("avogel", "security-operator")] = {
        "status": "Provisioned",
        "roleDefinitionId": "5f2222b1-57c3-48ba-8ad5-d4759f1fde6f",
        "directoryScopeId": f"/devices/{demo.LAPTOP_MDE_ID}",
    }
    confirmed, _ = await service.deprovision(session, runtime.gateway, row, "second")
    assert confirmed
    assert suite.entra_pim.active == {}, "the second attempt acted instead of replaying"


async def test_all_live_psm_sessions_of_the_account_are_terminated(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
    suite: MockSuite,
) -> None:
    """A second PSM session on the same account, under another recording reference, ends too."""
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    await decide(app, session, runtime, caller, waiting["id"])
    await decide(app, session, runtime, caller, waiting["id"], approver="msteiner")
    suite.cyberark.sessions["psm-0099"] = {
        "sessionId": "psm-0099",
        "accountId": "31_7",
        "user": "avogel",
        "recordingRef": "psm-rec-other",
        "isLive": True,
    }
    response = await client.post(f"/access-sessions/{waiting['id']}/end")
    assert response.json()["status"] == "ended"
    assert not any(s["isLive"] for s in suite.cyberark.sessions.values())
    assert suite.cyberark.checked_out == {}


async def test_vault_cleanup_is_verified(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
    suite: MockSuite,
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    await decide(app, session, runtime, caller, waiting["id"])
    await decide(app, session, runtime, caller, waiting["id"], approver="msteiner")
    held = list(suite.cyberark.checked_out)
    original = suite.cyberark.checked_out.copy()

    class StickyVault(PamGateway):
        """The vault silently keeps the lock on check-in."""

        async def checkin(self, *, account_id: str, user_id: str, key: str) -> None:
            await super().checkin(account_id=account_id, user_id=user_id, key=key)
            suite.cyberark.checked_out.update(original)

    runtime.gateway = StickyVault(runtime.gateway.registry)
    response = await client.post(f"/access-sessions/{waiting['id']}/end")
    assert response.json()["endedAt"] is None, "not ended while the vault still holds it"
    assert held == list(suite.cyberark.checked_out)


async def test_reassignment_revokes_an_auto_approved_session(
    client: httpx.AsyncClient, session: AsyncSession, runtime: AccessRuntime, suite: MockSuite
) -> None:
    edr = (await connect(client, INCIDENT, LAPTOP)).json()
    assert await sweep(runtime, NOW + timedelta(seconds=15)) == 0
    await _set_ticket(session, INCIDENT, assignee_id="bfrei")
    session.add(
        OutboxEvent(
            event_type="ticket.assigned",
            aggregate_type="ticket",
            aggregate_id=INCIDENT,
            actor_id="rkeller",
            payload={"ticketId": INCIDENT, "assigneeId": "bfrei"},
        )
    )
    await session.commit()
    assert await sweep(runtime, NOW + timedelta(seconds=30)) == 1
    row = await session_row(session, edr["id"])
    assert row.end_reason is not None
    assert row.end_reason.value == "revoked"
    assert suite.entra_pim.active == {}


async def test_changed_facts_revoke_an_auto_approved_session(
    client: httpx.AsyncClient, session: AsyncSession, runtime: AccessRuntime
) -> None:
    edr = (await connect(client, INCIDENT, LAPTOP)).json()
    await _set_ticket(session, INCIDENT, priority=Priority.MEDIUM)
    assert await sweep(runtime, NOW + timedelta(seconds=15)) == 1, "history no longer complete"
    assert (await session_row(session, edr["id"])).end_reason is not None


async def test_group_removal_revokes_an_approved_session(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
) -> None:
    """avogel works the ticket through the team only (bfrei is the assignee): approved."""
    await _set_ticket(session, UNLINKED, assignee_id="bfrei")
    session.add(link(UNLINKED, LAPTOP))
    await session.commit()
    waiting = (await connect(client, UNLINKED, LAPTOP)).json()
    assert waiting["status"] == "waiting_for_approval"
    row = await decide(app, session, runtime, caller, waiting["id"])
    assert row.status.value == "active"
    assert await sweep(runtime, NOW + timedelta(seconds=15)) == 0
    await session.execute(
        delete(GroupMember).where(GroupMember.user_id == "avogel", GroupMember.group_id == "soc-ir")
    )
    await session.commit()
    assert await sweep(runtime, NOW + timedelta(seconds=30)) == 1
    ended = await session_row(session, waiting["id"])
    assert ended.end_reason is not None
    assert ended.end_reason.value == "revoked"


async def test_a_classification_raise_revokes(
    client: httpx.AsyncClient, session: AsyncSession, runtime: AccessRuntime
) -> None:
    edr = (await connect(client, INCIDENT, LAPTOP)).json()
    await _set_ticket(session, INCIDENT, classification=Classification.CID)
    assert await sweep(runtime, NOW + timedelta(seconds=15)) == 1
    row = await session_row(session, edr["id"])
    assert row.end_reason is not None
    assert row.end_reason.value == "revoked"


async def test_a_deactivated_user_is_revoked(
    client: httpx.AsyncClient, session: AsyncSession, runtime: AccessRuntime
) -> None:
    edr = (await connect(client, INCIDENT, LAPTOP)).json()
    await session.execute(update(User).where(User.id == "avogel").values(active=False))
    await session.commit()
    assert await sweep(runtime, NOW + timedelta(seconds=15)) == 1
    assert (await session_row(session, edr["id"])).ended_at is not None


async def test_auto_approved_sessions_are_reviewed_by_someone_else(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
) -> None:
    edr = (await connect(client, INCIDENT, LAPTOP)).json()
    assert (edr["reviewRequired"], edr["reviewedBy"]) == (True, None)
    row = await session_row(session, edr["id"])
    assert row.review_required

    async def review_as(name: str) -> AccessSession:
        """Like a request: scoped and kept over the audited refusal's rollback, then the
        kept scope ends (FT-080)."""
        caller.use(name)
        await apply_row_security(session, caller.principal, keep=True)
        try:
            row = await service.review(
                session, caller.principal, runtime, fake_request(app), UUID(edr["id"]), NOW
            )
            await session.commit()
            return row
        finally:
            end_kept_scope(session)

    caller.use("pfrei")
    pending = await service.pending_reviews(session, caller.principal, NOW)
    assert [p.id for p in pending] == [edr["id"]]
    for name in ("avogel", "bfrei", "aweber"):
        with pytest.raises(ApiError) as refused:
            await review_as(name)
        assert refused.value.status == 404
    reviewed = await review_as("pfrei")
    assert (reviewed.reviewed_by, reviewed.reviewed_at) == ("pfrei", NOW)
    with pytest.raises(ApiError) as again:
        await review_as("msteiner")
    assert again.value.details["reason"] == "no_review_pending"
    kinds = [e.event_type for e in await events_of(session, edr["id"])]
    assert kinds.count("access_session.reviewed") == 1


async def test_approved_sessions_need_no_review(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    assert waiting["reviewRequired"] is False


async def _denials(session: AsyncSession, before: int) -> list[OutboxEvent]:
    return [
        e
        for e in await outbox_since(session, before)
        if e.payload.get("audit")
        in ({"outcome": "denied"}, {"outcome": "denied", "sourceIp": "127.0.0.1"})
    ]


async def test_refused_connects_are_audited(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, runtime: AccessRuntime
) -> None:
    cases: list[tuple[str, dict[str, object], int]] = [
        ("step_up", {}, 401),
        ("unknown_target", {"targetEntityId": "device:nope"}, 422),
        ("unknown_ticket", {}, 404),
    ]
    for name, body, status_code in cases:
        caller.use("avogel", step_up=name != "step_up")
        before = await outbox_count(session)
        ticket = "SEC-INC-99999" if name == "unknown_ticket" else INCIDENT
        response = await connect(client, ticket, str(body.get("targetEntityId", LAPTOP)))
        assert response.status_code == status_code, name
        [denied] = await _denials(session, before)
        assert denied.event_type == "access_session.request"
        assert denied.payload["status"] == status_code
        assert denied.activity_processed_at is not None
    await _set_ticket(session, INCIDENT, state="resolved")
    before = await outbox_count(session)
    assert (await connect(client, INCIDENT, LAPTOP)).status_code == 409
    [denied] = await _denials(session, before)
    assert denied.payload["reason"] == "ticket_not_open"


async def test_rate_limited_connects_are_audited(
    client: httpx.AsyncClient, session: AsyncSession, runtime: AccessRuntime
) -> None:
    runtime.limiter = RateLimiter(1)
    await connect(client, INCIDENT, LAPTOP)
    before = await outbox_count(session)
    assert (await connect(client, INCIDENT, FILE_SERVER)).status_code == 429
    [denied] = await _denials(session, before)
    assert denied.payload["status"] == 429


async def test_refused_extends_and_ends_are_audited(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    edr = (await connect(client, INCIDENT, LAPTOP)).json()
    before = await outbox_count(session)
    assert (
        await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 200})
    ).status_code == 409
    caller.use("bfrei")
    assert (
        await client.post(f"/access-sessions/{edr['id']}/extend", json={"minutes": 15})
    ).status_code == 403
    caller.use("aweber")
    assert (await client.post(f"/access-sessions/{edr['id']}/end")).status_code == 403
    denied = await _denials(session, before)
    assert [(d.event_type, d.payload["status"]) for d in denied] == [
        ("access_session.extend", 409),
        ("access_session.extend", 403),
        ("access_session.end", 403),
    ]
    assert all(d.aggregate_id == edr["id"] for d in denied)
    row = await session_row(session, edr["id"])
    assert row.expires_at == NOW + timedelta(minutes=60), "refused work was rolled back"


async def test_refused_decisions_are_audited(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    before = await outbox_count(session)
    error = await decide_error(app, session, runtime, caller, waiting["id"], approver="bfrei")
    assert error.status == 404
    [denied] = await _denials(session, before)
    assert (denied.event_type, denied.actor_id) == ("access_session.decide", "bfrei")


class _Stub(PamGateway):
    def __init__(self, accounts: list[VaultAccount]) -> None:
        super().__init__(LazyRegistry([]))
        self.accounts = accounts

    async def edr_device(self, device_id: str) -> EdrDevice | None:
        return None

    async def vault_accounts(self, device_id: str) -> list[VaultAccount]:
        return self.accounts


async def test_personal_account_check_ignores_case() -> None:
    accounts = [VaultAccount("31_7", "ADM-AVogel", "WinServerLocal", ("PSM-RDP",), None)]
    with pytest.raises(TargetError, match="no_access_path"):
        await plan_access(_Stub(accounts), FILE_SERVER, None, "bfrei")
    plan = await plan_access(_Stub(accounts), FILE_SERVER, None, "avogel")
    assert plan.role is JitRole.SERVER_ADMIN


async def test_tier0_needs_two_different_approvers(
    app: FastAPI,
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    runtime: AccessRuntime,
    suite: MockSuite,
) -> None:
    waiting = (await connect(client, INCIDENT, FILE_SERVER)).json()
    assert waiting["role"] == "domain_admin"
    row = await decide(app, session, runtime, caller, waiting["id"])
    assert row.status.value == "waiting_for_approval"
    twice = await decide_error(app, session, runtime, caller, waiting["id"])
    assert twice.status == 404, "the same approver cannot fill both steps"
    assert suite.cyberark.checked_out == {}
    row = await decide(app, session, runtime, caller, waiting["id"], approver="msteiner")
    assert row.status.value == "active"


async def test_unknown_sessions_answer_404_like_hidden_ones(
    app: FastAPI, session: AsyncSession, runtime: AccessRuntime, caller: Caller
) -> None:
    unknown = await decide_error(
        app, session, runtime, caller, "00000000-0000-4000-8000-0000000000aa"
    )
    assert unknown.status == 404


async def test_session_review_columns_reach_the_database(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    edr = (await connect(client, INCIDENT, LAPTOP)).json()
    row = await session_row(session, edr["id"])
    assert row.created_at is not None
    assert edr["createdAt"] is not None
    stored = await session.scalar(
        select(AccessSession.review_required).where(AccessSession.id == row.id)
    )
    assert stored is True
