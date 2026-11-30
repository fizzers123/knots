"""JIT access sessions: connect, approve, review, extend, end and revoke.

Order of a connect (``createAccessSession``):

1. Rate limit, the ticket under row level security (``404`` if not readable), the target
   (a visible device, else ``422``).
2. Policy: ``can(access_session.request)`` (``403``).
3. The ticket must be open for access; then step-up MFA (``401 step_up_required``).
4. The access path is planned from the EDR and the vault, never from the request.
5. ``vibesoar_policy.jit.evaluate`` with the facts from the ticket's history decides:
   auto-approve, approver needed, or deny. The ticket is the justification; the request
   carries none. An activation the PIM cannot scope to the device is never auto-approved.
6. Auto-approved: the session is committed as ``activating`` **before** any PAM call, so a
   crash can never leave an activated role without a record (the revocation loop cleans
   it up). Then role activation (Entra PIM, scoped to the device) or account check-out
   (CyberArk), then the recorded session start. Any failure deprovisions what was done.

The PAM steps (role activated, account checked out, session started, failed) are in the
requester's name when the requester's own request opens the session (auto-approved), and
in KNOTS' name (``actor_id`` ``NULL``) when an approver's decision does: the outbox refuses
an event in another person's name than the request's (migration 0040, FT-080), and the
approver did not check anything out. The requester stays on the session row
(``requested_by``) that every event names (``sessionId``).

Every refusal of a connect, extend, end, decision or review is audited (outcome
``denied``) after the request's own work was rolled back, then the error is returned.

A session ends only after its deprovisioning was verified at the PAM. Until then it is
*revocation pending*: ``endReason`` set, ``endedAt`` empty, one
``access_session.revocation_pending`` alert, and the revocation loop retries.
"""

import math
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from typing import Final
from uuid import UUID, uuid4

from fastapi import Request
from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.access import events
from vibesoar_api.access.facts import jit_facts
from vibesoar_api.access.pam import PIM, VAULT, PamError, PamGateway, PamRefusedError
from vibesoar_api.access.runtime import AccessRuntime
from vibesoar_api.access.targets import (
    PIM_ROLES,
    TIER0_ROLES,
    AccessPlan,
    TargetError,
    plan_access,
)
from vibesoar_api.audit import Outcome, SensitiveResource, record_read
from vibesoar_api.auth import require_step_up
from vibesoar_api.authz import apply_row_security
from vibesoar_api.entities import VisibilityRule, get_visibility_rule
from vibesoar_api.entities.service import get_entity
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.access import (
    MAX_SESSION_MINUTES,
    AccessSession,
    AccessSessionCreate,
    AccessSessionExtend,
)
from vibesoar_contracts.enums import (
    AccessEndReason,
    AccessMethod,
    AccessSessionStatus,
    ApprovalDecision,
    ApprovalSubjectType,
    Classification,
    EntityKind,
    ErrorCode,
    Role,
    TicketType,
)
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db.models import AccessSession as SessionRow
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import GroupMember, OutboxEvent, User
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_policy import (
    Action,
    Actor,
    ApprovalRecord,
    ApprovalRequirement,
    ApprovalStatus,
    Reason,
    Resource,
    ResourceKind,
    Subject,
    active_policy,
    can,
    check_approver,
    cleared_for,
)
from vibesoar_policy.four_eyes import ApprovalStep, status
from vibesoar_policy.jit import (
    MAX_SESSION,
    JitOutcome,
    JitRequest,
    evaluate,
    expires_at,
    may_extend,
)

OPEN_STATUSES: Final = frozenset(
    {
        AccessSessionStatus.WAITING_FOR_APPROVAL,
        AccessSessionStatus.ACTIVATING,
        AccessSessionStatus.ACTIVE,
    }
)
INCIDENT_WORKFLOW: Final = "incident"
SESSION_STATES: Final[dict[str, frozenset[str]]] = {
    "task": frozenset({"open", "in_progress"}),
    "request": frozenset({"approved"}),
}
"""Ticket states (per workflow) in which sessions may exist. Any other state, for example
``resolved``, ends them. Unknown states and workflows count as closed. The incident
workflow's states are the active policy's allowlist (``open_incident_states``,
:func:`session_states`)."""
HISTORY_INCOMPLETE: Final = "history_incomplete"
UNSCOPED_ACTIVATION: Final = "unscoped_activation"
TIER0_REQUIREMENT: Final = ApprovalRequirement(
    steps=(ApprovalStep(frozenset({Role.APPROVER})), ApprovalStep(frozenset({Role.APPROVER})))
)
"""Tier-0 (domain) accounts: two different approvers."""


def session_states(workflow_id: str) -> frozenset[str]:
    """The ticket states of ``workflow_id`` in which sessions may exist. For incidents,
    the open incident states of the active policy (``jit``'s allowlist)."""
    if workflow_id == INCIDENT_WORKFLOW:
        return active_policy().open_incident_states
    return SESSION_STATES.get(workflow_id, frozenset())


def ticket_allows_sessions(ticket_type: TicketType, state: str) -> bool:
    return state in session_states(workflow_for(ticket_type).id)


def approval_requirement(role: str) -> ApprovalRequirement:
    """Two approvers for a tier-0 role (code), else the active policy's requirement for
    JIT access that is not auto-approved."""
    if role in TIER0_ROLES:
        return TIER0_REQUIREMENT
    return active_policy().access_session_requirement


def conflict(reason: str, message: str, **details: JsonValue) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason, **details})


def not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Access session not found")


def revocation_pending(row: SessionRow) -> bool:
    return row.end_reason is not None and row.ended_at is None


def to_contract(row: SessionRow) -> AccessSession:
    return AccessSession(
        id=str(row.id),
        ticket_id=row.ticket_id,
        target_entity_id=row.target_entity_id,
        role=row.role,
        pam_provider=row.pam_provider,
        account=row.account,
        method=row.method,
        status=row.status,
        started_at=row.started_at,
        expires_at=row.expires_at,
        ended_at=row.ended_at,
        end_reason=row.end_reason,
        recording_ref=row.recording_ref,
        review_required=row.review_required,
        reviewed_by=row.reviewed_by,
        created_at=row.created_at,
    )


def session_resource(
    ticket: tickets.LoadedTicket, *, requested_by: str, status: str, session_id: str = ""
) -> Resource:
    """Same attributes as ``vibesoar_api.authz.access_session_resource``."""
    model = ticket.model
    return Resource(
        kind=ResourceKind.ACCESS_SESSION,
        id=session_id,
        ticket_id=model.id,
        ticket_type=model.type,
        state=status,
        classification=model.classification,
        assignment_group_id=model.assignment_group_id,
        assignee_id=model.assignee_id,
        requester_id=requested_by,
        creator_id=requested_by,
    )


async def commit_and_rescope(session: AsyncSession, principal: Principal) -> None:
    """Commit, then scope the request again (``SET LOCAL`` ends with the transaction),
    kept until the request ends (``apply_row_security(..., keep=True)``)."""
    await session.commit()
    await apply_row_security(session, principal, keep=True)


def justification(ticket: TicketRow, session_id: UUID) -> str:
    """The ticket is the justification. Ids and codes only: titles may hold CID."""
    return (
        f"KNOTS {ticket.id} ({ticket.type.value}, {ticket.priority.value}, "
        f"{ticket.state}), JIT session {session_id}"
    )


async def _audit_refusal(
    session: AsyncSession,
    principal: Principal,
    request: Request | None,
    operation: str,
    resource_id: str,
    error: ApiError,
) -> None:
    """Roll back the request's own work, then commit an audit-only ``denied`` record."""
    await session.rollback()
    details: dict[str, JsonValue] = {"status": error.status, "code": error.code.value}
    for key, value in error.details.items():
        if isinstance(value, str | int | bool):
            details[key] = value
    await record_read(
        session,
        principal,
        SensitiveResource.ACCESS_SESSION,
        resource_id,
        request=request,
        verb=operation,
        outcome=Outcome.DENIED,
        details=details,
    )


async def _guarded[T](
    session: AsyncSession,
    principal: Principal,
    request: Request | None,
    operation: str,
    resource_id: str,
    call: Callable[[], Awaitable[T]],
) -> T:
    try:
        return await call()
    except ApiError as error:
        await _audit_refusal(session, principal, request, operation, resource_id, error)
        raise


def _step_up(runtime: AccessRuntime, request: Request | None, principal: Principal) -> None:
    if request is None:
        raise ApiError(401, ErrorCode.STEP_UP_REQUIRED, "Step-up required")
    require_step_up(runtime.settings.step_up_max_age_seconds)(request, principal)


async def _load_row(session: AsyncSession, session_id: UUID) -> SessionRow | None:
    return await session.scalar(
        select(SessionRow)
        .where(SessionRow.id == session_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


async def _row_and_ticket(
    session: AsyncSession, principal: Principal, session_id: UUID, now: datetime
) -> tuple[SessionRow, tickets.LoadedTicket]:
    """The session and its ticket; ``404`` if either is unknown or the ticket hidden."""
    row = await _load_row(session, session_id)
    if row is None:
        raise not_found()
    ticket = await tickets.load(session, row.ticket_id, now)
    if ticket is None or not tickets.readable(principal, ticket):
        raise not_found()
    return row, ticket


class _Snapshot(BaseModel):
    """The requester as authenticated at request time (from the ``requested`` event)."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    roles: list[Role] = Field(max_length=10)
    groups: list[str] = Field(max_length=200)
    clearance: Classification


class _Requested(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    minutes: int = Field(ge=1, le=MAX_SESSION_MINUTES)
    pim_scope: str | None = Field(default=None, alias="pimScope", max_length=256)
    requester: _Snapshot


async def requested(session: AsyncSession, row: SessionRow) -> _Requested | None:
    """The ``requested`` event of the session (append-only outbox; app_rw cannot change it)."""
    payload = await session.scalar(
        select(OutboxEvent.payload)
        .where(
            OutboxEvent.aggregate_type == events.AGGREGATE,
            OutboxEvent.aggregate_id == str(row.id),
            OutboxEvent.event_type == events.REQUESTED,
        )
        .order_by(OutboxEvent.id)
        .limit(1)
    )
    try:
        return _Requested.model_validate(payload)
    except ValidationError:
        return None


async def requester_subject(session: AsyncSession, row: SessionRow) -> Subject | None:
    """The requester now: roles and clearance from request time, groups only where the
    directory still lists the membership, nothing for a deactivated user."""
    asked = await requested(session, row)
    if asked is None:
        return None
    active = await session.scalar(select(User.active).where(User.id == row.requested_by))
    if not active:
        return None
    live = set(
        await session.scalars(
            select(GroupMember.group_id).where(GroupMember.user_id == row.requested_by)
        )
    )
    return Actor(
        user_id=row.requested_by,
        roles=frozenset(asked.requester.roles),
        group_ids=frozenset(g for g in asked.requester.groups if g in live),
        max_classification=asked.requester.clearance,
    )


def _remaining_minutes(until: datetime, now: datetime, floor: int) -> int:
    return max(floor, math.ceil((until - now).total_seconds() / 60))


def step_actor(principal: Principal, row: SessionRow) -> str | None:
    """Who the PAM steps of ``row`` are recorded for in ``principal``'s request: the
    requester in their own request, KNOTS (``None``) in an approver's."""
    return row.requested_by if principal.user_id == row.requested_by else None


def _live_response_recording(machine_id: str | None, session_id: UUID) -> str:
    """Defender records every live response command under the analyst's identity."""
    return f"mde-lr:{machine_id}:{session_id}"


async def provision(
    session: AsyncSession,
    gateway: PamGateway,
    row: SessionRow,
    plan: AccessPlan,
    ticket: TicketRow,
    actor_id: str | None,
) -> None:
    """Activate, check out and start. Emits one event per step, in ``actor_id``'s name
    (:func:`step_actor`). Raises ``PamError``."""
    if row.started_at is None or row.expires_at is None:
        raise PamRefusedError("plan", "not_started")
    reason = justification(ticket, row.id)
    minutes = math.ceil((row.expires_at - row.started_at).total_seconds() / 60)
    key = f"jit:{row.id}"
    if plan.method is AccessMethod.EDR_LIVE_RESPONSE:
        if plan.pim_role is None or plan.machine_id is None:
            raise PamRefusedError("plan", "incomplete")
        await gateway.activate_role(
            user_id=row.requested_by,
            pim_role=plan.pim_role,
            ticket_id=ticket.id,
            justification=reason,
            minutes=max(15, minutes),
            scope=plan.scope,
            key=f"{key}:activate",
        )
        events.emit_session_event(
            session,
            events.ROLE_ACTIVATED,
            row,
            actor_id,
            verb="activated",
            obj=f"PIM role {plan.pim_role} for {row.target_entity_id}",
            provider=PIM,
            pimRole=plan.pim_role,
            pimScope=plan.scope or "tenant",
            justification="ticket",
            expiresAt=events.iso(row.expires_at),
        )
        row.recording_ref = _live_response_recording(plan.machine_id, row.id)
        return
    if plan.vault_account_id is None or plan.component is None:
        raise PamRefusedError("plan", "incomplete")
    await gateway.checkout(
        account_id=plan.vault_account_id,
        user_id=row.requested_by,
        ticket_id=ticket.id,
        reason=reason,
        minutes=max(5, minutes),
        key=f"{key}:checkout",
    )
    events.emit_session_event(
        session,
        events.ACCOUNT_CHECKED_OUT,
        row,
        actor_id,
        verb="checked out",
        obj=f"vaulted account {row.account} for {row.target_entity_id}",
        provider=VAULT,
        account=row.account,
        justification="ticket",
        expiresAt=events.iso(row.expires_at),
    )
    row.recording_ref = await gateway.start_recorded_session(
        account_id=plan.vault_account_id,
        device_id=row.target_entity_id,
        component=plan.component,
        user_id=row.requested_by,
        ticket_id=ticket.id,
        reason=reason,
        key=f"{key}:start",
    )


async def deprovision(
    session: AsyncSession, gateway: PamGateway, row: SessionRow, reason: str
) -> tuple[bool, dict[str, JsonValue]]:
    """Undo every PAM step, then read the PAM state back.

    Every attempt has its own idempotency keys, so a retry acts again instead of getting
    an earlier "nothing to do" answer. Returns whether the PAM confirmed that nothing of
    the session is left, and each step as ``ok`` or an error code.
    """
    key = f"jit:{row.id}:end:{uuid4().hex}"
    results: dict[str, JsonValue] = {}
    if row.pam_provider == PIM:
        pim_role = PIM_ROLES.get(row.role)
        if pim_role is None:
            return False, {"roleDeactivation": "unknown_role"}
        asked = await requested(session, row)
        scope = asked.pim_scope if asked is not None else None
        try:
            await gateway.deactivate_role(
                user_id=row.requested_by, pim_role=pim_role, scope=scope, key=f"{key}:deactivate"
            )
            results["roleDeactivation"] = "ok"
        except PamError as error:
            results["roleDeactivation"] = error.error_type
        try:
            still = await gateway.role_active(
                user_id=row.requested_by, pim_role=pim_role, scope=scope
            )
            results["roleCheck"] = "still_active" if still else "ok"
        except PamError as error:
            results["roleCheck"] = error.error_type
        return results["roleCheck"] == "ok", results

    async def leftovers() -> tuple[list[str], list[str]]:
        accounts = await gateway.vault_accounts(row.target_entity_id)
        mine = {a.account_id for a in accounts if a.user_name == row.account}
        held = [
            a.account_id
            for a in accounts
            if a.account_id in mine and a.locked_by == row.requested_by
        ]
        live = await gateway.live_sessions(
            recording_ref=row.recording_ref, account_ids=mine, user_id=row.requested_by
        )
        return live, held

    try:
        live, held = await leftovers()
        for number, psm_session in enumerate(live):
            try:
                await gateway.terminate_session(
                    session_id=psm_session, reason=reason, key=f"{key}:terminate:{number}"
                )
            except PamError as error:
                results["sessionTermination"] = error.error_type
        results.setdefault("sessionTermination", "ok")
        for account_id in held:
            try:
                await gateway.checkin(
                    account_id=account_id, user_id=row.requested_by, key=f"{key}:checkin"
                )
            except PamError as error:
                results["accountCheckin"] = error.error_type
        results.setdefault("accountCheckin", "ok")
        live, held = await leftovers()
        results["vaultCheck"] = "ok" if not live and not held else "still_active"
    except PamError as error:
        results["vaultCheck"] = error.error_type
    return results["vaultCheck"] == "ok", results


def end_row(
    session: AsyncSession,
    row: SessionRow,
    actor_id: str | None,
    reason: AccessEndReason,
    now: datetime,
    cleanup: dict[str, JsonValue],
) -> None:
    row.status = AccessSessionStatus.ENDED
    row.end_reason = reason
    row.ended_at = now
    events.emit_session_event(
        session,
        events.ENDED,
        row,
        actor_id,
        verb="ended",
        endReason=reason.value,
        pamCleanup=cleanup,
    )


def finish(
    session: AsyncSession,
    row: SessionRow,
    actor_id: str | None,
    reason: AccessEndReason,
    now: datetime,
    confirmed: bool,
    cleanup: dict[str, JsonValue],
) -> None:
    """End the session if the PAM confirmed the cleanup, else keep it revocation pending.

    A session that is no longer open is reopened as ``activating``: the PAM still has it.
    """
    if confirmed:
        end_row(session, row, actor_id, reason, now, cleanup)
        return
    first = not revocation_pending(row)
    if row.status not in OPEN_STATUSES:
        row.status = AccessSessionStatus.ACTIVATING
    row.end_reason = reason
    row.ended_at = None
    if first:
        events.emit_session_event(
            session,
            events.REVOCATION_PENDING,
            row,
            actor_id,
            verb="could not revoke",
            endReason=reason.value,
            pamCleanup=cleanup,
            alert=True,
        )


async def revoke(
    session: AsyncSession,
    gateway: PamGateway,
    row: SessionRow,
    actor_id: str | None,
    reason: AccessEndReason,
    now: datetime,
) -> None:
    if row.status is AccessSessionStatus.WAITING_FOR_APPROVAL and not revocation_pending(row):
        end_row(session, row, actor_id, reason, now, {})
        return
    confirmed, cleanup = await deprovision(session, gateway, row, f"revoked ({reason.value})")
    finish(session, row, actor_id, reason, now, confirmed, cleanup)


async def activate(
    session: AsyncSession,
    principal: Principal,
    runtime: AccessRuntime,
    row: SessionRow,
    plan: AccessPlan,
    ticket: TicketRow,
    now: datetime,
    *,
    minutes: int,
) -> SessionRow:
    """Provision an approved session. Commits ``activating`` first (see module doc).

    Revoked while the PAM was working (ticket resolved): the session is undone at once, and
    stays revocation pending if the PAM does not confirm it.
    """
    row.status = AccessSessionStatus.ACTIVATING
    row.started_at = now
    row.expires_at = expires_at(now, minutes)
    await session.flush()
    await commit_and_rescope(session, principal)
    actor_id = step_actor(principal, row)
    try:
        await provision(session, runtime.gateway, row, plan, ticket, actor_id)
    except PamError as failure:
        events.emit_session_event(
            session,
            events.FAILED,
            row,
            actor_id,
            verb="could not open",
            step=failure.step,
            errorType=failure.error_type,
        )
        await revoke(session, runtime.gateway, row, None, AccessEndReason.FAILED, now)
        await session.flush()
        await session.commit()
        raise ApiError(
            409,
            ErrorCode.CONNECTOR_UNAVAILABLE,
            "The privileged session could not be opened",
            {"reason": "pam_failed", "step": failure.step, "sessionId": str(row.id)},
        ) from None
    recording_ref = row.recording_ref
    current = await _load_row(session, row.id)
    if (
        current is None
        or current.status is not AccessSessionStatus.ACTIVATING
        or (revocation_pending(current))
    ):
        if current is not None:
            current.recording_ref = recording_ref
            reason = current.end_reason or AccessEndReason.REVOKED
            confirmed, cleanup = await deprovision(
                session, runtime.gateway, current, "revoked during activation"
            )
            if not confirmed:
                finish(session, current, None, reason, now, False, cleanup)
            elif revocation_pending(current):
                end_row(session, current, None, reason, now, cleanup)
        await session.commit()
        raise conflict("session_revoked", "The session was revoked while it was opening")
    current.status = AccessSessionStatus.ACTIVE
    current.recording_ref = recording_ref
    events.emit_session_event(
        session,
        events.STARTED,
        current,
        actor_id,
        verb="opened",
        obj=f"a recorded privileged session to {current.target_entity_id} as {current.role}",
        recordingRef=current.recording_ref,
        startedAt=events.iso(current.started_at),
        expiresAt=events.iso(current.expires_at),
        reviewRequired=current.review_required,
    )
    await session.flush()
    return current


async def _plan(runtime: AccessRuntime, target: str, role: str | None, user: str) -> AccessPlan:
    try:
        return await plan_access(runtime.gateway, target, role, user)
    except TargetError as error:
        if error.code == "role_not_available":
            raise ApiError(
                422,
                ErrorCode.VALIDATION_FAILED,
                "This role is not available for the target",
                {"field": "role", "reason": error.code},
            ) from None
        raise conflict(error.code, "No privileged access path to this target") from None
    except PamError as error:
        raise ApiError(
            409,
            ErrorCode.CONNECTOR_UNAVAILABLE,
            "The PAM or EDR could not be reached",
            {"reason": "pam_unavailable", "step": error.step},
        ) from None


def snapshot(principal: Principal) -> dict[str, JsonValue]:
    return {
        "roles": [r.value for r in sorted(principal.roles)],
        "groups": [g for g in sorted(principal.group_ids)],
        "clearance": principal.max_classification.value,
    }


async def create(
    session: AsyncSession,
    principal: Principal,
    runtime: AccessRuntime,
    request: Request,
    ticket_id: str,
    body: AccessSessionCreate,
    now: datetime,
    visibility: VisibilityRule | None = None,
) -> SessionRow:
    return await _guarded(
        session,
        principal,
        request,
        "request",
        ticket_id,
        lambda: _create(session, principal, runtime, request, ticket_id, body, now, visibility),
    )


async def _serialise_connects(session: AsyncSession, lock_key: str) -> None:
    """Serialise connects of one requester to one target until the row is committed."""
    await session.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(lock_key, 0))))


async def _create(
    session: AsyncSession,
    principal: Principal,
    runtime: AccessRuntime,
    request: Request,
    ticket_id: str,
    body: AccessSessionCreate,
    now: datetime,
    visibility: VisibilityRule | None,
) -> SessionRow:
    runtime.limiter.check(principal.user_id)
    ticket = await tickets.require_readable(session, principal, ticket_id, now)
    visible = (visibility or get_visibility_rule()).entities(principal)
    entity = await get_entity(session, body.target_entity_id, visible)
    if entity is None or entity.kind is not EntityKind.DEVICE:
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "Unknown target",
            {"field": "targetEntityId", "reason": "unknown_target"},
        )
    target = entity.id
    probe = session_resource(
        ticket,
        requested_by=principal.user_id,
        status=AccessSessionStatus.WAITING_FOR_APPROVAL.value,
    )
    allowed = can(principal, Action.ACCESS_SESSION_REQUEST, probe)
    if not allowed:
        raise ApiError(
            403,
            ErrorCode.FORBIDDEN,
            "Not permitted",
            {"reason": "not_permitted", "policyReason": allowed.reason.value},
        )
    if not ticket_allows_sessions(ticket.row.type, ticket.row.state):
        raise conflict("ticket_not_open", "The ticket is not open for privileged access")
    _step_up(runtime, request, principal)

    await _serialise_connects(session, f"jit:{ticket.row.id}:{target}:{principal.user_id}")
    existing = await session.scalar(
        select(SessionRow.id).where(
            SessionRow.ticket_id == ticket.row.id,
            SessionRow.target_entity_id == target,
            SessionRow.requested_by == principal.user_id,
            SessionRow.ended_at.is_(None),
            SessionRow.status.in_(OPEN_STATUSES),
        )
    )
    if existing is not None:
        raise conflict("session_already_open", "A session is already open", sessionId=str(existing))

    plan = await _plan(runtime, target, body.role, principal.user_id)
    facts = await jit_facts(session, ticket.row)
    decision = evaluate(
        principal,
        probe,
        JitRequest(
            ticket=facts.ticket, target_entity_id=target, role=plan.role, minutes=body.minutes
        ),
    )
    if decision.outcome is JitOutcome.DENY:
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": decision.reason.value})
    reason = decision.reason.value
    auto = decision.outcome is JitOutcome.AUTO_APPROVE
    if auto and not facts.complete:
        auto, reason = False, HISTORY_INCOMPLETE
    if auto and not plan.scoped:
        auto, reason = False, UNSCOPED_ACTIVATION

    await ensure_caller(session, principal)
    requirement = approval_requirement(plan.role)
    row = SessionRow(
        id=uuid4(),
        ticket_id=ticket.row.id,
        target_entity_id=target,
        requested_by=principal.user_id,
        role=plan.role.value,
        pam_provider=plan.pam_provider,
        account=plan.account,
        method=plan.method,
        status=(
            AccessSessionStatus.ACTIVATING if auto else AccessSessionStatus.WAITING_FOR_APPROVAL
        ),
        review_required=auto,
        created_at=now,
    )
    session.add(row)
    await session.flush()
    events.emit_session_event(
        session,
        events.REQUESTED,
        row,
        principal.user_id,
        verb="requested",
        decision="auto_approved" if auto else "approval_required",
        reason=reason,
        reviewRequired=auto,
        approvalsRequired=0 if auto else requirement.approvals_needed,
        minutes=body.minutes,
        pimScope=plan.scope,
        requester=snapshot(principal),
        justification="ticket",
    )
    if not auto:
        session.add_all(
            ApprovalRow(
                subject_type=ApprovalSubjectType.ACCESS_SESSION,
                subject_id=str(row.id),
                step=step,
                requested_by=principal.user_id,
            )
            for step in range(1, requirement.approvals_needed + 1)
        )
        await session.flush()
        return row
    return await activate(
        session, principal, runtime, row, plan, ticket.row, now, minutes=body.minutes
    )


async def _approvals(session: AsyncSession, row: SessionRow) -> list[ApprovalRow]:
    return list(
        await session.scalars(
            select(ApprovalRow)
            .where(
                ApprovalRow.subject_type == ApprovalSubjectType.ACCESS_SESSION,
                ApprovalRow.subject_id == str(row.id),
            )
            .order_by(ApprovalRow.step)
            .with_for_update()
        )
    )


def _records(rows: list[ApprovalRow]) -> tuple[ApprovalRecord, ...]:
    return tuple(
        ApprovalRecord(
            step=a.step,
            approver_id=a.approver_id,
            approved=a.decision is ApprovalDecision.APPROVE,
        )
        for a in rows
        if a.decision is not None and a.approver_id is not None
    )


def may_decide(principal: Principal, classification: Classification) -> bool:
    rules = active_policy().rules
    return cleared_for(principal, classification) and any(
        Action.ACCESS_SESSION_DECIDE in rules.get(role, {}) for role in principal.roles
    )


async def decide(
    session: AsyncSession,
    principal: Principal,
    runtime: AccessRuntime,
    request: Request | None,
    session_id: UUID,
    decision: ApprovalDecision,
    note: str,
    now: datetime,
) -> SessionRow:
    """Approve or reject the next approval step of a waiting session (four-eyes, NFR-05).

    Unknown sessions and sessions the caller may not decide both answer ``404``. Tier-0
    roles need two different approvers. Not a contract route yet: ``decideApproval`` has
    no owner; whoever wires it calls this for ``subjectType: access_session``.
    """
    return await _guarded(
        session,
        principal,
        request,
        "decide",
        str(session_id),
        lambda: _decide(session, principal, runtime, request, session_id, decision, note, now),
    )


async def _decide(
    session: AsyncSession,
    principal: Principal,
    runtime: AccessRuntime,
    request: Request | None,
    session_id: UUID,
    decision: ApprovalDecision,
    note: str,
    now: datetime,
) -> SessionRow:
    row = await _load_row(session, session_id)
    if row is None:
        raise not_found()
    ticket = await tickets.load(session, row.ticket_id, now)
    if ticket is None or not may_decide(principal, ticket.model.classification):
        raise not_found()
    rows = await _approvals(session, row)
    records = _records(rows)
    requirement = approval_requirement(row.role)
    if (
        row.status is not AccessSessionStatus.WAITING_FOR_APPROVAL
        or row.ended_at is not None
        or revocation_pending(row)
        or len(rows) < requirement.approvals_needed
    ):
        raise conflict("not_waiting_for_approval", "The session is not waiting for approval")
    resource = session_resource(
        ticket, requested_by=row.requested_by, status=row.status.value, session_id=str(row.id)
    )
    verdict = check_approver(principal, resource, records, requirement)
    if not verdict:
        if verdict.reason in {Reason.ALREADY_DECIDED, Reason.NOT_WAITING}:
            raise conflict(verdict.reason.value, "The session is not waiting for approval")
        raise ApiError(
            404, ErrorCode.NOT_FOUND, "Access session not found", {"reason": verdict.reason.value}
        )
    if not ticket_allows_sessions(ticket.row.type, ticket.row.state):
        raise conflict("ticket_not_open", "The ticket is not open for privileged access")
    deadline = row.created_at + timedelta(minutes=runtime.settings.approval_timeout_minutes)
    if now >= deadline:
        raise conflict("approval_expired", "The request expired before it was approved")
    _step_up(runtime, request, principal)

    await ensure_caller(session, principal)
    step = verdict.step or 1
    approval = rows[step - 1]
    approval.approver_id = principal.user_id
    approval.decision = decision
    approval.decided_at = now
    approval.note = note[:2000]
    if decision is ApprovalDecision.REJECT:
        row.status = AccessSessionStatus.REJECTED
        row.ended_at = now
        events.emit_session_event(
            session, events.REJECTED, row, principal.user_id, verb="rejected", step=step
        )
        await session.flush()
        return row
    decided = (*records, ApprovalRecord(step=step, approver_id=principal.user_id, approved=True))
    events.emit_session_event(
        session,
        events.APPROVED,
        row,
        principal.user_id,
        verb="approved",
        obj=f"privileged access to {row.target_entity_id} (step {step} of "
        f"{requirement.approvals_needed})",
        step=step,
        stepsRequired=requirement.approvals_needed,
    )
    if status(requirement, decided) is not ApprovalStatus.APPROVED:
        await session.flush()
        return row

    plan = await _plan(runtime, row.target_entity_id, row.role, row.requested_by)
    asked = await requested(session, row)
    if (
        plan.method is not row.method
        or plan.pam_provider != row.pam_provider
        or asked is None
        or plan.scope != asked.pim_scope
    ):
        raise conflict("target_changed", "The target changed since the request; ask again")
    return await activate(
        session, principal, runtime, row, plan, ticket.row, now, minutes=asked.minutes
    )


async def review(
    session: AsyncSession,
    principal: Principal,
    runtime: AccessRuntime,
    request: Request | None,
    session_id: UUID,
    now: datetime,
) -> SessionRow:
    """Record the review of an auto-approved session by an approver other than the
    requester (four-eyes; the database enforces it too). No contract route yet."""
    return await _guarded(
        session,
        principal,
        request,
        "review",
        str(session_id),
        lambda: _review(session, principal, runtime, request, session_id, now),
    )


async def _review(
    session: AsyncSession,
    principal: Principal,
    runtime: AccessRuntime,
    request: Request | None,
    session_id: UUID,
    now: datetime,
) -> SessionRow:
    row = await _load_row(session, session_id)
    if row is None:
        raise not_found()
    ticket = await tickets.load(session, row.ticket_id, now)
    if (
        ticket is None
        or not may_decide(principal, ticket.model.classification)
        or principal.user_id == row.requested_by
    ):
        raise not_found()
    if not row.review_required or row.reviewed_by is not None:
        raise conflict("no_review_pending", "This session has no pending review")
    _step_up(runtime, request, principal)
    await ensure_caller(session, principal)
    row.reviewed_by = principal.user_id
    row.reviewed_at = now
    events.emit_session_event(session, events.REVIEWED, row, principal.user_id, verb="reviewed")
    await session.flush()
    return row


async def pending_reviews(
    session: AsyncSession, principal: Principal, now: datetime
) -> list[AccessSession]:
    """Auto-approved sessions waiting for review that ``principal`` may review."""
    rows = list(
        await session.scalars(
            select(SessionRow)
            .where(SessionRow.review_required, SessionRow.reviewed_by.is_(None))
            .order_by(SessionRow.created_at)
        )
    )
    result: list[AccessSession] = []
    for row in rows:
        ticket = await tickets.load(session, row.ticket_id, now)
        if (
            ticket is not None
            and may_decide(principal, ticket.model.classification)
            and row.requested_by != principal.user_id
        ):
            result.append(to_contract(row))
    return result


async def extend(
    session: AsyncSession,
    principal: Principal,
    runtime: AccessRuntime,
    request: Request,
    session_id: UUID,
    body: AccessSessionExtend,
    now: datetime,
) -> SessionRow:
    return await _guarded(
        session,
        principal,
        request,
        "extend",
        str(session_id),
        lambda: _extend(session, principal, runtime, request, session_id, body, now),
    )


async def _extend(
    session: AsyncSession,
    principal: Principal,
    runtime: AccessRuntime,
    request: Request,
    session_id: UUID,
    body: AccessSessionExtend,
    now: datetime,
) -> SessionRow:
    """An approver approved the session's duration, not more: a longer one needs a new
    approval."""
    runtime.limiter.check(principal.user_id)
    row, ticket = await _row_and_ticket(session, principal, session_id, now)
    if row.requested_by != principal.user_id:
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "not_requester"})
    _step_up(runtime, request, principal)
    if (
        row.status is not AccessSessionStatus.ACTIVE
        or row.ended_at is not None
        or revocation_pending(row)
        or row.started_at is None
        or row.expires_at is None
        or row.expires_at <= now
    ):
        raise conflict("not_active", "Only an active session can be extended")
    resource = session_resource(
        ticket, requested_by=row.requested_by, status=row.status.value, session_id=str(row.id)
    )
    if not can(principal, Action.ACCESS_SESSION_REQUEST, resource):
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "not_permitted"})
    new_expiry = row.expires_at + timedelta(minutes=body.minutes)
    if new_expiry > row.started_at + MAX_SESSION:
        raise conflict(
            "exceeds_maximum",
            "Sessions last at most 4 hours from their start",
            latestExpiresAt=events.iso(row.started_at + MAX_SESSION),
        )
    asked = await requested(session, row)
    if asked is None:
        raise conflict("needs_new_approval", "The request record is missing; ask again")
    facts = await jit_facts(session, ticket.row)
    if not may_extend(
        row.started_at,
        row.expires_at,
        body.minutes,
        ticket=facts.ticket,
        requester_id=principal.user_id,
    ):
        raise conflict("not_extendable", "The ticket or its assignment no longer allows this")
    if row.review_required:
        again = evaluate(
            principal,
            resource,
            JitRequest(
                ticket=facts.ticket,
                target_entity_id=row.target_entity_id,
                role=row.role,
                minutes=body.minutes,
            ),
        )
        if again.outcome is not JitOutcome.AUTO_APPROVE or not facts.complete:
            raise conflict(
                "needs_new_approval",
                "The session no longer qualifies for auto-approval; request a new one",
                policyReason=again.reason.value,
            )
    elif new_expiry > row.started_at + timedelta(minutes=asked.minutes):
        raise conflict(
            "needs_new_approval",
            "Longer than the approved duration; request a new session",
            approvedMinutes=asked.minutes,
        )
    key = f"jit:{row.id}:extend:{int(new_expiry.timestamp())}"
    reason = justification(ticket.row, row.id)
    try:
        if row.pam_provider == PIM:
            pim_role = PIM_ROLES.get(row.role)
            if pim_role is None:
                raise conflict("no_access_path", "Unknown role")
            await runtime.gateway.activate_role(
                user_id=row.requested_by,
                pim_role=pim_role,
                ticket_id=row.ticket_id,
                justification=reason,
                minutes=_remaining_minutes(new_expiry, now, 15),
                scope=asked.pim_scope,
                key=key,
            )
        else:
            accounts = await runtime.gateway.vault_accounts(row.target_entity_id)
            account = next((a for a in accounts if a.user_name == row.account), None)
            if account is None:
                raise conflict("no_access_path", "The vaulted account is gone")
            await runtime.gateway.checkout(
                account_id=account.account_id,
                user_id=row.requested_by,
                ticket_id=row.ticket_id,
                reason=reason,
                minutes=_remaining_minutes(new_expiry, now, 5),
                key=key,
            )
    except PamError as error:
        raise ApiError(
            409,
            ErrorCode.CONNECTOR_UNAVAILABLE,
            "The PAM could not extend the session",
            {"reason": "pam_failed", "step": error.step},
        ) from None
    previous = row.expires_at
    row.expires_at = new_expiry
    events.emit_session_event(
        session,
        events.EXTENDED,
        row,
        principal.user_id,
        verb="extended",
        obj=f"privileged access to {row.target_entity_id} by {body.minutes} minutes",
        minutes=body.minutes,
        previousExpiresAt=events.iso(previous),
        expiresAt=events.iso(new_expiry),
    )
    await session.flush()
    return row


async def end(
    session: AsyncSession,
    principal: Principal,
    runtime: AccessRuntime,
    request: Request | None,
    session_id: UUID,
    now: datetime,
) -> SessionRow:
    return await _guarded(
        session,
        principal,
        request,
        "end",
        str(session_id),
        lambda: _end(session, principal, runtime, session_id, now),
    )


async def _end(
    session: AsyncSession,
    principal: Principal,
    runtime: AccessRuntime,
    session_id: UUID,
    now: datetime,
) -> SessionRow:
    row, ticket = await _row_and_ticket(session, principal, session_id, now)
    resource = session_resource(
        ticket, requested_by=row.requested_by, status=row.status.value, session_id=str(row.id)
    )
    if row.requested_by == principal.user_id:
        reason = AccessEndReason.USER_ENDED
    elif Role.APPROVER in principal.roles or can(
        principal, Action.ACCESS_SESSION_REQUEST, resource
    ):
        reason = AccessEndReason.REVOKED
    else:
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": "not_permitted"})
    if row.ended_at is not None or row.status not in OPEN_STATUSES:
        raise conflict("not_open", "The session has already ended")
    await revoke(session, runtime.gateway, row, principal.user_id, row.end_reason or reason, now)
    await session.flush()
    return row


async def list_for_ticket(
    session: AsyncSession, principal: Principal, request: Request, ticket_id: str, now: datetime
) -> list[AccessSession]:
    ticket = await tickets.require_readable(session, principal, ticket_id, now)
    rows = list(
        await session.scalars(
            select(SessionRow)
            .where(SessionRow.ticket_id == ticket.row.id)
            .order_by(SessionRow.created_at.desc(), SessionRow.id)
        )
    )
    for row in rows:
        await record_read(
            session,
            principal,
            SensitiveResource.ACCESS_SESSION,
            str(row.id),
            request=request,
            details={"ticketId": row.ticket_id},
            commit=False,
        )
    if rows:
        await session.commit()
    return [to_contract(r) for r in rows]


async def revocation_reason(
    session: AsyncSession,
    runtime: AccessRuntime,
    row: SessionRow,
    ticket: TicketRow | None,
    now: datetime,
) -> AccessEndReason | None:
    """Why ``row`` must end now, or ``None``. Re-checks the requester's entitlement and,
    for auto-approved sessions, the auto-approval itself (review M4). A session already
    revocation pending answers its own reason, so the loop tries again."""
    if row.end_reason is not None:
        return row.end_reason
    if ticket is None or not ticket_allows_sessions(ticket.type, ticket.state):
        return AccessEndReason.TICKET_RESOLVED
    settings = runtime.settings
    if row.status is AccessSessionStatus.WAITING_FOR_APPROVAL:
        if now >= row.created_at + timedelta(minutes=settings.approval_timeout_minutes):
            return AccessEndReason.EXPIRED
    elif row.status is AccessSessionStatus.ACTIVATING:
        grace = timedelta(minutes=settings.activation_grace_minutes)
        if row.started_at is None or now >= row.started_at + grace:
            return AccessEndReason.FAILED
    elif row.expires_at is None or now >= row.expires_at:
        return AccessEndReason.EXPIRED

    subject = await requester_subject(session, row)
    if subject is None:
        return AccessEndReason.REVOKED
    [loaded] = await tickets.hydrate(session, [ticket], now)
    resource = session_resource(
        loaded, requested_by=row.requested_by, status=row.status.value, session_id=str(row.id)
    )
    if not can(subject, Action.ACCESS_SESSION_REQUEST, resource):
        return AccessEndReason.REVOKED
    if row.review_required:
        facts = await jit_facts(session, ticket)
        again = evaluate(
            subject,
            resource,
            JitRequest(
                ticket=facts.ticket,
                target_entity_id=row.target_entity_id,
                role=row.role,
                minutes=15,
            ),
        )
        if again.outcome is not JitOutcome.AUTO_APPROVE or not facts.complete:
            return AccessEndReason.REVOKED
    return None
