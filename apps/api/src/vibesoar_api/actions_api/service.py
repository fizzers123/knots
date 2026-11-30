"""Action runs and approvals over HTTP (NFR-05, NFR-12, NFR-16).

Same semantics as the worker's ``ActionService``: ``plan_run`` validates the request
against the connector catalog, ``action_runs.idempotency_key`` is unique and a repeated
request returns the existing run, a run that needs no approval is queued and the worker
task ``vibesoar.actions.execute_run`` is deferred in the same transaction. The number of
approvals comes from the VS-011 four-eyes rules (``vibesoar_policy.four_eyes``), not the
SDK's local default, and every request and decision goes through ``vibesoar_policy.can``.

``decideApproval`` dispatches on the approval's subject: access sessions go to
``vibesoar_api.access.service.decide`` (JIT, step-up, PAM), runs of the identity module
to ``vibesoar_api.identity.service.decide_run`` (it reconciles memberships), every other
action run is decided here. Request tickets have no pending approval rows; they are
decided with ``decideTicket``.
"""

import re
from collections.abc import Sequence
from datetime import datetime
from uuid import UUID, uuid4

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api import connector_runtime
from vibesoar_api.access import service as access
from vibesoar_api.access.runtime import get_runtime as get_access_runtime
from vibesoar_api.actions_api.runtime import run_spec
from vibesoar_api.authz import action_run_resource, authorize
from vibesoar_api.identity import service as identity
from vibesoar_api.identity.actions import KEY_PREFIX as IDENTITY_KEY_PREFIX
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.kernel.queue import Deferrer
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_api.tickets.service import (
    LoadedTicket,
    load,
    masked_for,
    readable_unmasked,
    require_readable,
)
from vibesoar_connector_sdk import (
    ActionParams,
    ActionSpec,
    ConnectorRegistry,
    DryRunNotSupportedError,
    InvalidParamsError,
    UnknownActionError,
    plan_run,
)
from vibesoar_connector_sdk import ApprovalRequirement as SdkRequirement
from vibesoar_contracts.actions import ActionDefinition, ActionRun, ActionRunCreate
from vibesoar_contracts.approvals import (
    Approval,
    ApprovalDecisionRequest,
    ApprovalMaskedField,
    ApprovalQuery,
)
from vibesoar_contracts.enums import (
    ActionRunStatus,
    ApprovalDecision,
    ApprovalSubjectType,
    ErrorCode,
)
from vibesoar_db.models import AccessSession as SessionRow
from vibesoar_db.models import ActionRun as RunRow
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import OutboxEvent
from vibesoar_policy import Action, ApprovalRecord, Context, Reason, active_policy, mask_fields
from vibesoar_policy.classification import cleared_for
from vibesoar_policy.four_eyes import requirement_for_action
from vibesoar_policy.masking import DEFAULT_CID_TICKET_FIELDS, masks_dates

CLIENT_KEY = re.compile(r"^[A-Za-z0-9._-]{8,128}$")
"""Client idempotency keys. No ``:``, so they never collide with the keys KNOTS' own
modules use (``identity:<uuid>``, ``<ticket>:push:<n>``, playbook steps)."""
APPROVALS_MAX = 200
VIA = "vibesoar"
CONFLICT_REASONS = frozenset(
    {Reason.NOT_WAITING, Reason.ALREADY_DECIDED, Reason.SAME_APPROVER_TWICE}
)


def _conflict(reason: str, message: str, **details: JsonValue) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason, **details})


def _invalid(field: str, message: str, **details: JsonValue) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, message, {"field": field, **details})


def _not_found(what: str) -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, f"{what} not found")


class PolicyApprovalRule:
    """``ApprovalRule`` for ``plan_run`` with the bank's four-eyes rules (VS-011).

    Dry runs change nothing and never need approval. ``supportsDryRun`` stands in for the
    missing ``destructive`` flag, as in ``authz.action_run_resource``.
    """

    def requirement(
        self, spec: ActionSpec, params: ActionParams, *, dry_run: bool
    ) -> SdkRequirement:
        if dry_run:
            return SdkRequirement(0)
        targets = len(set(params.targets()))
        required = requirement_for_action(
            spec.risk_class,
            targets,
            spec.blast_radius_limit,
            destructive=spec.supports_dry_run,
        )
        reasons: list[str] = []
        if required.approvals_needed:
            reasons.append(f"risk class {spec.risk_class.value}")
        if spec.exceeds_blast_radius(params):
            reasons.append(
                f"{targets} targets exceed the blast-radius limit of {spec.blast_radius_limit}"
            )
        return SdkRequirement(required.approvals_needed, tuple(reasons))


def run_contract(row: RunRow) -> ActionRun:
    return ActionRun.model_validate(
        {
            "id": str(row.id),
            "action_id": row.action_id,
            "ticket_id": row.ticket_id,
            "params": row.params,
            "dry_run": row.dry_run,
            "targets": list(row.targets),
            "status": row.status,
            "requested_by": row.requested_by,
            "approved_by": row.approved_by,
            "idempotency_key": row.idempotency_key,
            "result": row.result,
            "created_at": row.created_at,
            "finished_at": row.finished_at,
            "planned_connector_version": row.planned_connector_version,
            "connector_version": row.connector_version,
            "implementation": row.implementation,
            "planned_connector_chain": row.planned_connector_chain,
            "connector_chain": row.connector_chain,
        }
    )


def approval_contract(row: ApprovalRow) -> Approval:
    return Approval(
        id=str(row.id),
        subject_type=row.subject_type,
        subject_id=row.subject_id,
        step=row.step,
        requested_by=row.requested_by,
        approver_group_id=row.approver_group_id,
        approver_id=row.approver_id,
        decision=row.decision,
        note=row.note,
        decided_at=row.decided_at,
    )


def _emit(
    session: AsyncSession,
    row: RunRow,
    event: str,
    actor_id: str,
    title: str,
    verb: str,
    extra: dict[str, JsonValue] | None = None,
) -> None:
    """One outbox event per state change, with the sentence for the activity note."""
    payload: dict[str, JsonValue] = {
        "ticketId": row.ticket_id,
        "actionId": row.action_id,
        "status": row.status.value,
        "dryRun": row.dry_run,
        "targets": list(row.targets),
        "verb": verb,
        "object": (f"a dry run of {title}" if row.dry_run else title)[:500],
        "via": VIA,
        "viaLabel": "KNOTS",
    }
    payload.update(extra or {})
    session.add(
        OutboxEvent(
            event_type=f"action_run.{event}",
            aggregate_type="action_run",
            aggregate_id=str(row.id),
            actor_id=actor_id,
            payload=dict(payload),
        )
    )


def list_actions(registry: ConnectorRegistry) -> list[ActionDefinition]:
    return sorted(registry.catalog.definitions(), key=lambda d: d.id)


async def request_run(
    session: AsyncSession,
    principal: Principal,
    registry: ConnectorRegistry,
    ticket_id: str,
    body: ActionRunCreate,
    now: datetime,
    deferrer: Deferrer,
) -> ActionRun:
    """Validate, authorize and store a run; queue it when no approval is needed.

    Under ``notebooks`` the run records the PROD Act notebook version that will execute it
    (NB-050b). A repeated request with the same idempotency key returns the stored run, and
    a queued one is deferred again: that heals a deferral lost in a crash."""
    ticket = await require_readable(session, principal, ticket_id, now, unmasked=True)
    if not CLIENT_KEY.match(body.idempotency_key):
        raise _invalid(
            "idempotencyKey", "Use 8 to 128 letters, digits, dots, dashes or underscores"
        )
    try:
        plan = plan_run(registry.catalog, PolicyApprovalRule(), body)
    except UnknownActionError:
        raise _invalid("actionId", "Unknown action") from None
    except DryRunNotSupportedError:
        raise _invalid("dryRun", "This action has no dry run") from None
    except InvalidParamsError as error:
        raise _invalid("params", "Invalid parameters", errors=list(error.errors)) from None

    params: dict[str, JsonValue] = plan.params.model_dump(mode="json", by_alias=True)
    planned = await connector_runtime.planned_version(session, plan.spec.connector_id, plan.spec.id)
    draft = ActionRun(
        id=str(uuid4()),
        action_id=plan.spec.id,
        ticket_id=ticket.model.id,
        params=params,
        dry_run=plan.dry_run,
        targets=list(plan.targets),
        status=plan.initial_status,
        requested_by=principal.user_id,
        idempotency_key=body.idempotency_key,
        created_at=now,
        planned_connector_version=planned.version if planned is not None else None,
        planned_connector_chain=planned.chain if planned is not None else None,
    )
    authorize(
        principal,
        Action.ACTION_RUN_REQUEST,
        action_run_resource(draft, plan.spec.definition(), ticket.model),
    )
    await ensure_caller(session, principal)
    row = await session.scalar(
        insert(RunRow)
        .values(
            id=UUID(draft.id),
            action_id=draft.action_id,
            ticket_id=draft.ticket_id,
            params=params,
            dry_run=draft.dry_run,
            targets=list(draft.targets),
            status=draft.status,
            requested_by=draft.requested_by,
            idempotency_key=draft.idempotency_key,
            created_at=now,
            planned_connector_version=draft.planned_connector_version,
            planned_connector_chain=draft.planned_connector_chain,
        )
        .on_conflict_do_nothing(index_elements=["idempotency_key"])
        .returning(RunRow)
    )
    if row is None:
        existing = await session.scalar(
            select(RunRow).where(RunRow.idempotency_key == body.idempotency_key)
        )
        same = (
            existing is not None
            and existing.action_id == draft.action_id
            and existing.ticket_id == draft.ticket_id
            and existing.requested_by == draft.requested_by
            and existing.dry_run == draft.dry_run
            and existing.params == params
        )
        if existing is None or not same:
            raise _conflict(
                "idempotency_key_reused", "The idempotency key was used for another request"
            )
        if existing.status is ActionRunStatus.QUEUED:
            await deferrer(session, existing.id)
        return run_contract(existing)
    for step in range(1, plan.approval.approvals_needed + 1):
        session.add(
            ApprovalRow(
                subject_type=ApprovalSubjectType.ACTION_RUN,
                subject_id=str(row.id),
                step=step,
                requested_by=principal.user_id,
                approver_group_id=ticket.model.assignment_group_id,
            )
        )
    _emit(
        session,
        row,
        "requested",
        principal.user_id,
        plan.spec.title,
        "requested approval for" if plan.approval.required else "started",
        {
            "approvalsNeeded": plan.approval.approvals_needed,
            "approvalReasons": list(plan.approval.reasons),
            **(
                {
                    "plannedConnectorVersion": planned.version,
                    "plannedConnectorChain": planned.chain,
                }
                if planned is not None
                else {}
            ),
        },
    )
    await session.flush()
    if row.status is ActionRunStatus.QUEUED:
        await deferrer(session, row.id)
    return run_contract(row)


async def list_runs(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> list[ActionRun]:
    """The runs of a readable ticket, newest first. Run parameters and results cannot be
    masked, so a masked cid read gets 404 (NFR-07)."""
    ticket = await require_readable(session, principal, ticket_id, now, unmasked=True)
    rows = await session.scalars(
        select(RunRow)
        .where(RunRow.ticket_id == ticket.model.id)
        .order_by(RunRow.created_at.desc(), RunRow.id)
    )
    return [run_contract(r) for r in rows]


async def get_run(
    session: AsyncSession, principal: Principal, run_id: UUID, now: datetime
) -> ActionRun:
    """Readable with the ticket, or by a decider (see ``may_see``): an approver needs the
    run's parameters and targets to decide. Otherwise 404, like an unknown run."""
    row = await session.get(RunRow, run_id)
    if row is None:
        raise _not_found("Action run")
    ticket = await load(session, row.ticket_id, now)
    if ticket is None or not may_see(principal, ticket, ApprovalSubjectType.ACTION_RUN):
        raise _not_found("Action run")
    return run_contract(row)


async def _subject_ticket(session: AsyncSession, approval: ApprovalRow) -> str | None:
    """The ticket an approval's subject belongs to, or ``None``.

    An owner approval of a config version (ADR 0017), a connector version (ADR 0018) or a
    layer backend (ADR 0019) has no ticket. Suppressions (``decideSuppression``, FT-030),
    breaches (the breach routes, AN-013, AN-060), insider cases (the insider case routes,
    AN-022) and legal hold releases (``decideLegalHoldRelease``, AN-024) are decided by
    their own routes only, never here."""
    match approval.subject_type:
        case ApprovalSubjectType.TICKET:
            return approval.subject_id
        case ApprovalSubjectType.ACTION_RUN:
            run = await session.get(RunRow, _uuid(approval.subject_id))
            return None if run is None else run.ticket_id
        case ApprovalSubjectType.ACCESS_SESSION:
            row = await session.get(SessionRow, _uuid(approval.subject_id))
            return None if row is None else row.ticket_id
        case ApprovalSubjectType.CONFIG_VERSION:
            return None
        case ApprovalSubjectType.CONNECTOR_VERSION:
            return None
        case ApprovalSubjectType.LAYER_BACKEND:
            return None
        case ApprovalSubjectType.SUPPRESSION:
            return None
        case (
            ApprovalSubjectType.BREACH_ASSESSMENT
            | ApprovalSubjectType.BREACH_DRAFT
            | ApprovalSubjectType.BREACH_NOTICE
            | ApprovalSubjectType.BREACH_DISCOVERY
        ):
            return None
        case (
            ApprovalSubjectType.INSIDER_REVEAL
            | ApprovalSubjectType.INSIDER_COLLECTION
            | ApprovalSubjectType.INSIDER_EXTENSION
            | ApprovalSubjectType.INSIDER_START
        ):
            return None
        case ApprovalSubjectType.LEGAL_HOLD_RELEASE:
            return None


DECIDE_ACTION = {
    ApprovalSubjectType.ACTION_RUN: Action.ACTION_RUN_DECIDE,
    ApprovalSubjectType.ACCESS_SESSION: Action.ACCESS_SESSION_DECIDE,
    ApprovalSubjectType.TICKET: Action.TICKET_DECIDE,
}


def may_see(principal: Principal, ticket: LoadedTicket, subject_type: ApprovalSubjectType) -> bool:
    """An approval is visible to whoever may read its ticket, and to deciders: a role
    with the decide rule for its subject and clearance for the ticket's classification
    (an approver usually does not work the ticket's queue). Four-eyes is checked when
    deciding, not here. A masked read of a ``cid`` ticket does not count (NFR-07)."""
    if readable_unmasked(principal, ticket):
        return True
    action = DECIDE_ACTION[subject_type]
    rules = active_policy().rules
    return cleared_for(principal, ticket.model.classification) and any(
        action in rules.get(role, {}) for role in principal.roles
    )


def decision_time_withheld(
    principal: Principal, ticket: LoadedTicket, approval: ApprovalRow
) -> bool:
    """A decided step of a request ticket whose ``updatedAt`` or ``closedAt`` is masked for
    the caller (AN-105): its ``decidedAt`` is the ``updatedAt`` of that moment, and a
    rejection's is the ``closedAt``. ``Approval`` names no masked fields, so the list
    leaves such a step out, as a list leaves out a ticket whose sort field is masked
    (AN-085). The caller's own decision stays: their own act, which they account for. The
    list has no total and no cursor, and what is left out depends on the ticket's masking
    only, never on a time, so the shorter list tells nothing the ticket's ``maskedFields``
    does not. A run's or a session's step never moves the ticket's dates and stays."""
    if approval.subject_type is not ApprovalSubjectType.TICKET or approval.decided_at is None:
        return False
    if approval.approver_id == principal.user_id:
        return False
    return masks_dates(masked_for(principal, ticket))


NOTE = ApprovalMaskedField.NOTE.value


def approval_shown(principal: Principal, ticket: LoadedTicket, row: ApprovalRow) -> Approval:
    """The approval as the caller reads it (NFR-07, AN-107): its note is free text that can
    repeat its ticket's title or description, so where either is masked for the caller the
    note keeps the marker, as they do, and ``maskedFields`` names it. The approver reading
    their own note sees it: their own act. The note is replaced before the approval is
    validated again, so no error can carry it."""
    approval = approval_contract(row)
    if not approval.note or row.approver_id == principal.user_id:
        return approval
    if not set(DEFAULT_CID_TICKET_FIELDS) & masked_for(principal, ticket):
        return approval
    payload = mask_fields(
        approval.model_dump(mode="json", by_alias=True), [NOTE], reveal=False, text_fields={NOTE}
    )
    payload["maskedFields"] = [NOTE]
    return Approval.model_validate(payload)


def _uuid(raw: str) -> UUID:
    try:
        return UUID(raw)
    except ValueError:
        return UUID(int=0)


async def list_approvals(
    session: AsyncSession, principal: Principal, query: ApprovalQuery, now: datetime
) -> list[Approval]:
    """Approvals whose subject belongs to a ticket the caller may read.

    ``pending`` (default) keeps the undecided steps; otherwise only decided ones. A decided
    step of a request ticket whose dates are masked for the caller is left out, unless the
    caller decided it (:func:`decision_time_withheld`, AN-105).
    """
    stmt = select(ApprovalRow)
    if query.pending:
        stmt = stmt.where(ApprovalRow.decision.is_(None))
    else:
        stmt = stmt.where(ApprovalRow.decision.is_not(None))
    if query.subject_type is not None:
        stmt = stmt.where(ApprovalRow.subject_type == query.subject_type)
    rows = list(
        await session.scalars(
            stmt.order_by(ApprovalRow.created_at.desc(), ApprovalRow.id).limit(APPROVALS_MAX * 5)
        )
    )
    tickets: dict[str, LoadedTicket | None] = {}
    result: list[Approval] = []
    for approval in rows:
        ticket_id = await _subject_ticket(session, approval)
        if ticket_id is None:
            continue
        if ticket_id not in tickets:
            tickets[ticket_id] = await load(session, ticket_id, now)
        ticket = tickets[ticket_id]
        if ticket is None or not may_see(principal, ticket, approval.subject_type):
            continue
        if decision_time_withheld(principal, ticket, approval):
            continue
        result.append(approval_shown(principal, ticket, approval))
        if len(result) >= APPROVALS_MAX:
            break
    return result


async def _steps(
    session: AsyncSession, subject_type: ApprovalSubjectType, subject_id: str
) -> list[ApprovalRow]:
    rows = await session.scalars(
        select(ApprovalRow)
        .where(ApprovalRow.subject_type == subject_type, ApprovalRow.subject_id == subject_id)
        .order_by(ApprovalRow.step)
        .with_for_update()
    )
    return list(rows)


def _require_next_step(rows: Sequence[ApprovalRow], approval_id: UUID) -> ApprovalRow:
    """Steps are decided in order: only the first undecided one may be decided."""
    pending = next((r for r in rows if r.decision is None), None)
    if pending is None:
        raise _conflict(Reason.ALREADY_DECIDED.value, "No open approval step")
    if pending.id != approval_id:
        raise _conflict("not_next_step", "Decide the earlier approval step first")
    return pending


async def decide_approval(
    session: AsyncSession,
    principal: Principal,
    registry: ConnectorRegistry,
    request: Request,
    approval_id: UUID,
    body: ApprovalDecisionRequest,
    now: datetime,
    deferrer: Deferrer,
) -> Approval:
    approval = await session.get(ApprovalRow, approval_id)
    if approval is None:
        raise _not_found("Approval")
    ticket_id = await _subject_ticket(session, approval)
    if ticket_id is None:
        raise _not_found("Approval")
    ticket = await load(session, ticket_id, now)
    if ticket is None or not may_see(principal, ticket, approval.subject_type):
        raise _not_found("Approval")
    match approval.subject_type:
        case ApprovalSubjectType.TICKET:
            raise _conflict("use_decide_ticket", "Request tickets are decided with decideTicket")
        case ApprovalSubjectType.ACCESS_SESSION:
            _require_next_step(
                await _steps(session, approval.subject_type, approval.subject_id), approval_id
            )
            await access.decide(
                session,
                principal,
                get_access_runtime(request),
                request,
                UUID(approval.subject_id),
                body.decision,
                body.note,
                now,
            )
        case ApprovalSubjectType.ACTION_RUN:
            run = await session.get(RunRow, UUID(approval.subject_id), with_for_update=True)
            if run is None:
                raise _not_found("Approval")
            _require_next_step(
                await _steps(session, approval.subject_type, approval.subject_id), approval_id
            )
            if run.idempotency_key.startswith(IDENTITY_KEY_PREFIX):
                await identity.decide_run(
                    session, principal, run.id, body.decision, body.note, now, deferrer
                )
            else:
                await _decide_run(session, principal, registry, run, body, now, deferrer)
    await session.flush()
    await session.refresh(approval)
    return approval_contract(approval)


async def _decide_run(
    session: AsyncSession,
    principal: Principal,
    registry: ConnectorRegistry,
    run: RunRow,
    body: ApprovalDecisionRequest,
    now: datetime,
    deferrer: Deferrer,
) -> None:
    spec = run_spec(registry, run.idempotency_key, run.action_id)
    if spec is None:
        raise _conflict("unknown_action", "The action is not in this process's catalog")
    definition = spec.definition()
    ticket = await load(session, run.ticket_id, now)
    if ticket is None:
        raise _not_found("Approval")
    rows = await _steps(session, ApprovalSubjectType.ACTION_RUN, str(run.id))
    records = tuple(
        ApprovalRecord(
            step=a.step,
            approver_id=a.approver_id,
            approved=a.decision is ApprovalDecision.APPROVE,
        )
        for a in rows
        if a.approver_id is not None and a.decision is not None
    )
    resource = action_run_resource(run_contract(run), definition, ticket.model)
    try:
        allowed = authorize(principal, Action.ACTION_RUN_DECIDE, resource, Context(records))
    except ApiError as error:
        reason = error.details.get("reason")
        if reason in {r.value for r in CONFLICT_REASONS}:
            raise _conflict(str(reason), "This run cannot be decided now") from None
        raise
    pending = next((a for a in rows if a.step == allowed.step and a.decision is None), None)
    if pending is None:
        raise _conflict(Reason.ALREADY_DECIDED.value, "No open approval step")
    await ensure_caller(session, principal)
    pending.approver_id = principal.user_id
    pending.decision = body.decision
    pending.decided_at = now
    pending.note = body.note
    approve = body.decision is ApprovalDecision.APPROVE
    if not approve:
        run.status = ActionRunStatus.REJECTED
        run.finished_at = now
        event = "rejected"
    elif all(a.decision is ApprovalDecision.APPROVE for a in rows):
        run.status = ActionRunStatus.QUEUED
        run.approved_by = principal.user_id
        event = "approved"
    else:
        event = "approval_recorded"
    await session.flush()
    title = spec.title
    _emit(
        session,
        run,
        event,
        principal.user_id,
        f"{title} (step {pending.step} of {len(rows)})",
        "approved" if approve else "rejected",
        {"step": pending.step, "stepsRequired": len(rows), "decision": body.decision.value},
    )
    if run.status is ActionRunStatus.QUEUED:
        await deferrer(session, run.id)
