"""Connect: authorization, targets, policy facts and failure handling (negative cases)."""

from datetime import timedelta

import httpx
import pytest
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.access import service
from vibesoar_api.access.pam import PamGateway
from vibesoar_api.access.revocation import sweep
from vibesoar_api.access.runtime import AccessRuntime, LazyRegistry
from vibesoar_api.access.settings import AccessSettings
from vibesoar_api.authz import apply_system_row_security
from vibesoar_api.kernel.principal import Principal
from vibesoar_connectors_mock import FailureMode
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.enums import Priority
from vibesoar_db.models import AccessSession, OutboxEvent, Ticket

from .conftest import (
    FILE_SERVER,
    HIDDEN,
    INCIDENT,
    LAPTOP,
    LAPTOP_2,
    MEDIUM,
    NOW,
    PROBLEM,
    UNLINKED,
    Caller,
    link,
    outbox_count,
    outbox_since,
    session_row,
)
from .helpers import as_knots_writers, connect, events_of


async def _sessions(session: AsyncSession) -> int:
    return int(await session.scalar(select(func.count()).select_from(AccessSession)) or 0)


async def _reason(session: AsyncSession, response: httpx.Response) -> object:
    assert response.status_code == 201, response.text
    assert response.json()["status"] == "waiting_for_approval"
    [requested] = await events_of(session, response.json()["id"])
    return requested.payload["reason"]


@pytest.mark.parametrize("name", ["rkeller", "aweber"])
async def test_roles_without_the_request_rule_are_denied_and_audited(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession, name: str
) -> None:
    caller.use(name)
    before = await outbox_count(session)
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.status_code == 403
    assert response.json()["details"]["reason"] == "not_permitted"
    assert await _sessions(session) == 0
    [denied] = await outbox_since(session, before)
    assert denied.event_type == "access_session.request"
    assert denied.actor_id == name
    assert denied.payload["audit"] == {"outcome": "denied", "sourceIp": "127.0.0.1"}
    assert denied.activity_processed_at is not None, "audit only, no activity note"


@pytest.mark.parametrize("name", ["tadmin", "lmeier"])
async def test_callers_who_cannot_read_the_ticket_get_404(
    client: httpx.AsyncClient, caller: Caller, name: str
) -> None:
    caller.use(name)
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.status_code == 404


async def test_unknown_ticket_is_404(client: httpx.AsyncClient) -> None:
    assert (await connect(client, "SEC-INC-99999", LAPTOP)).status_code == 404


@pytest.mark.parametrize(
    "target", ["device:does-not-exist", "user:jmeier", HIDDEN, "not-an-entity"]
)
async def test_unknown_hidden_or_non_device_targets_are_refused_alike(
    client: httpx.AsyncClient, session: AsyncSession, target: str
) -> None:
    response = await connect(client, INCIDENT, target)
    assert response.status_code == 422
    if target != "not-an-entity":
        assert response.json()["details"] == {"field": "targetEntityId", "reason": "unknown_target"}
    assert await _sessions(session) == 0


@pytest.mark.parametrize("minutes", [0, 14, 241, 10_000])
async def test_duration_outside_15_to_240_minutes_is_refused(
    client: httpx.AsyncClient, minutes: int
) -> None:
    assert (await connect(client, INCIDENT, LAPTOP, minutes=minutes)).status_code == 422


async def test_a_role_the_target_does_not_offer_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, suite: MockSuite
) -> None:
    """The isolated laptop is reachable only through EDR live response. The file server
    offers server_admin only; asking for an allowlisted role fails."""
    response = await connect(client, INCIDENT, LAPTOP, role="workstation_admin")
    assert response.status_code == 422
    assert response.json()["details"]["reason"] == "role_not_available"
    response = await connect(client, INCIDENT, FILE_SERVER, role="edr_live_response")
    assert response.status_code == 422
    assert await _sessions(session) == 0
    assert suite.entra_pim.active == {}


async def test_the_target_is_resolved_through_aliases(client: httpx.AsyncClient) -> None:
    response = await connect(client, INCIDENT, "device:FS-ZH01.corp.privatbank.example")
    assert response.status_code == 201, response.text
    assert response.json()["targetEntityId"] == FILE_SERVER


async def test_a_resolved_ticket_cannot_be_used(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await apply_system_row_security(session)
    await session.execute(update(Ticket).where(Ticket.id == INCIDENT).values(state="resolved"))
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "ticket_not_open"


async def test_one_open_session_per_requester_and_target(client: httpx.AsyncClient) -> None:
    first = await connect(client, INCIDENT, LAPTOP)
    second = await connect(client, INCIDENT, LAPTOP)
    assert second.status_code == 409
    assert second.json()["details"] == {
        "reason": "session_already_open",
        "sessionId": first.json()["id"],
    }


async def test_device_without_any_access_path(client: httpx.AsyncClient) -> None:
    """LAPTOP-ZH-0388 is not isolated and has no vaulted account."""
    response = await connect(client, INCIDENT, LAPTOP_2)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "no_access_path"


async def test_rate_limit(client: httpx.AsyncClient, runtime: AccessRuntime) -> None:
    runtime.limiter = type(runtime.limiter)(1)
    assert (await connect(client, INCIDENT, LAPTOP)).status_code == 201
    response = await connect(client, INCIDENT, FILE_SERVER)
    assert response.status_code == 429


async def test_auto_approval_needs_high_priority(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    assert await _reason(session, await connect(client, MEDIUM, LAPTOP)) == "priority_too_low"


async def test_auto_approval_needs_an_incident(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    assert await _reason(session, await connect(client, PROBLEM, LAPTOP)) == "not_an_incident"


async def test_auto_approval_needs_the_assignee(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    caller.use("bfrei")
    assert await _reason(session, await connect(client, INCIDENT, LAPTOP)) == "not_assignee"


async def test_a_target_linked_by_the_requester_needs_an_approver(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await as_knots_writers(session)
    session.add(link(UNLINKED, LAPTOP, actor="avogel"))
    await session.flush()
    assert await _reason(session, await connect(client, UNLINKED, LAPTOP)) == "self_linked_target"


async def test_the_first_linker_counts(client: httpx.AsyncClient, session: AsyncSession) -> None:
    """A later reference by someone else does not launder a self-made link."""
    await as_knots_writers(session)
    first = link(UNLINKED, LAPTOP, actor="avogel")
    later = link(UNLINKED, LAPTOP, actor=None)
    later.occurred_at = first.occurred_at + timedelta(minutes=5)
    session.add_all([first, later])
    await session.flush()
    assert await _reason(session, await connect(client, UNLINKED, LAPTOP)) == "self_linked_target"


@pytest.mark.parametrize(
    ("actor", "event_type", "payload", "reason"),
    [
        ("avogel", "ticket.assigned", {"assigneeId": "avogel"}, "self_assigned"),
        ("avogel", "ticket.updated", {"priority": "high"}, "self_raised_priority"),
        ("avogel", "ticket.transitioned", {"fromState": "resolved"}, "self_reopened"),
        pytest.param(
            "rkeller",
            "ticket.updated",
            {"priority": "critical"},
            "history_incomplete",
            id="history-says-critical-ticket-is-high",
        ),
        ("rkeller", "ticket.assigned", {"assigneeId": "bfrei"}, "history_incomplete"),
    ],
)
async def test_facts_the_requester_set_themselves_need_an_approver(
    client: httpx.AsyncClient,
    session: AsyncSession,
    actor: str,
    event_type: str,
    payload: dict[str, object],
    reason: str,
) -> None:
    await as_knots_writers(session)
    session.add(
        OutboxEvent(
            event_type=event_type,
            aggregate_type="ticket",
            aggregate_id=INCIDENT,
            actor_id=actor,
            payload={"ticketId": INCIDENT, **payload},
            occurred_at=NOW - timedelta(hours=1),
        )
    )
    await session.flush()
    assert await _reason(session, await connect(client, INCIDENT, LAPTOP)) == reason


async def test_jit_requests_do_not_link_their_target(
    client: httpx.AsyncClient, caller: Caller, session: AsyncSession
) -> None:
    """Asking for access (and being refused) must not make the device "linked"."""
    first = await connect(client, UNLINKED, LAPTOP)
    assert await _reason(session, first) == "target_not_linked"
    end = await client.post(f"/access-sessions/{first.json()['id']}/end")
    assert end.status_code == 200
    second = await connect(client, UNLINKED, LAPTOP)
    assert await _reason(session, second) == "target_not_linked"


async def test_a_priority_change_by_someone_else_keeps_auto_approval(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    await as_knots_writers(session)
    session.add(
        OutboxEvent(
            event_type="ticket.updated",
            aggregate_type="ticket",
            aggregate_id=INCIDENT,
            actor_id="rkeller",
            payload={"ticketId": INCIDENT, "fields": ["priority"], "priority": "critical"},
        )
    )
    await session.execute(
        update(Ticket).where(Ticket.id == INCIDENT).values(priority=Priority.CRITICAL)
    )
    await session.flush()
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.json()["status"] == "active"


async def test_without_connectors_connect_fails_closed(
    client: httpx.AsyncClient, runtime: AccessRuntime, session: AsyncSession
) -> None:
    runtime.gateway = PamGateway(LazyRegistry([]))
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "pam_unavailable"
    assert await _sessions(session) == 0


async def test_edr_outage_fails_closed(
    client: httpx.AsyncClient, suite: MockSuite, session: AsyncSession
) -> None:
    suite.defender_endpoint.inject_failure(FailureMode.SERVER_ERROR)
    response = await connect(client, INCIDENT, FILE_SERVER)
    assert response.status_code == 409
    assert response.json()["details"] == {"reason": "pam_unavailable", "step": "edr_lookup"}
    assert await _sessions(session) == 0


async def test_activation_failure_ends_the_session_as_failed(
    client: httpx.AsyncClient, suite: MockSuite, session: AsyncSession
) -> None:
    suite.entra_pim.inject_failure(FailureMode.SERVER_ERROR, operations=frozenset({"execute"}))
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.status_code == 409
    details = response.json()["details"]
    assert details["reason"] == "pam_failed"
    assert details["step"] == "role_activation"
    row = await session_row(session, str(details["sessionId"]))
    assert row.status.value == "ended"
    assert row.end_reason is not None
    assert row.end_reason.value == "failed"
    kinds = [e.event_type for e in await events_of(session, str(row.id))]
    assert kinds == [
        "access_session.requested",
        "access_session.failed",
        "access_session.ended",
    ]
    assert suite.entra_pim.active == {}


async def test_the_session_record_is_committed_before_the_pam_is_called(
    client: httpx.AsyncClient,
    runtime: AccessRuntime,
    session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A crash during activation leaves an ``activating`` record for the sweeper."""
    order: list[str] = []
    commit = service.commit_and_rescope

    async def recording_commit(db: AsyncSession, principal: Principal) -> None:
        order.append("commit")
        await commit(db, principal)

    class Spy(PamGateway):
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
            status = await session.scalar(select(AccessSession.status))
            order.append(f"pam:{status}")
            await super().activate_role(
                user_id=user_id,
                pim_role=pim_role,
                ticket_id=ticket_id,
                justification=justification,
                minutes=minutes,
                scope=scope,
                key=key,
            )

    monkeypatch.setattr(service, "commit_and_rescope", recording_commit)
    runtime.gateway = Spy(runtime.gateway.registry)
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.status_code == 201, response.text
    assert order == ["commit", "pam:activating"]
    row = await session_row(session, response.json()["id"])
    assert row.started_at == NOW
    assert row.expires_at == NOW + timedelta(minutes=60)


async def test_settings_bound_the_revocation_interval() -> None:
    with pytest.raises(ValueError, match="sweep_interval_seconds"):
        AccessSettings(sweep_interval_seconds=61)
    with pytest.raises(ValueError, match="step_up_max_age_seconds"):
        AccessSettings(step_up_max_age_seconds=3600)


async def test_a_session_revoked_while_opening_is_undone(
    client: httpx.AsyncClient, runtime: AccessRuntime, session: AsyncSession, suite: MockSuite
) -> None:
    """The ticket is resolved while the PAM activates the role: nothing stays active."""

    class Racing(PamGateway):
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
            await apply_system_row_security(session)
            await session.execute(
                update(Ticket).where(Ticket.id == ticket_id).values(state="resolved")
            )
            assert await sweep(runtime, NOW) == 1

    runtime.gateway = Racing(runtime.gateway.registry)
    response = await connect(client, INCIDENT, LAPTOP)
    assert response.status_code == 409
    assert response.json()["details"]["reason"] == "session_revoked"
    assert suite.entra_pim.active == {}
    [row] = list(await session.scalars(select(AccessSession)))
    assert row.end_reason is not None
    assert row.end_reason.value == "ticket_resolved"
