"""Every change of a suppression after its request (FT-030 step 2b, ADR 0025 S2, S4, S5).

Each function is one route and writes **exactly one outbox event** (one audit record, one
system note on the creating ticket), except :func:`suspend_all`, which writes one per
suppression it suspends, on each creating ticket (S4). A refusal raises before anything is
written: the rules are ``rules.py`` (route level) and ``vibesoar_policy.suppressions``
(the guardrails, four-eyes of a step).

- :func:`decide` (``decideSuppression``): one step of the waiting revision, bound to its
  scope and preview hashes. The steps are the stricter of the request's and the guardrails
  in force; the creator (and a renewal's requester) never decides; one person fills one
  step. The peer is an L2 analyst or a SOC lead of a detection or UEBA team; the SOC lead
  step a SOC lead of the ``detection`` owner team (:func:`in_owner_team`, ADR 0025 Q1).
  The **last required approval** activates the revision, after every guardrail again with
  the activation as the start: ``requested`` becomes ``active`` (``startsAt`` now), a
  renewal moves the record to its new revision and expiry. Nothing takes effect earlier
  (Q2). A rejection ends a request (``rejected``) or drops a renewal.
- :func:`renew`: a new revision with a fresh preview, approved like a creation, within
  ``renewal.windowDays`` before expiry or from ``suspended`` (then with the SOC lead step).
- :func:`end`, :func:`withdraw`.
- :func:`review` (Q3): a SOC lead other than the creator resumes (within the guardrails in
  force, the expiry unchanged) or ends a suspended suppression, always with a note.
- :func:`suspend_all`: the kill switch.
- :func:`flag`: an analyst flags a match; the suppression is suspended for review at once.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from pydantic import JsonValue
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config.settings import ConfigApiSettings, get_config_settings, owner_for
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.suppressions import events, preview, rules
from vibesoar_api.suppressions.records import (
    scope_json,
    scope_of,
    scope_sha256,
    steps_of,
    to_contract,
)
from vibesoar_api.suppressions.rules import STEP_NUMBER, DecisionFacts, Refusal, refuse
from vibesoar_api.suppressions.service import (
    GuardrailsInForce,
    creating_ticket,
    in_force,
    refused,
    request_facts,
    service_tier,
    steps_for,
    tier0_hosts,
)
from vibesoar_api.suppressions.settings import SuppressionApiSettings
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalSubjectType,
    Capability,
    Classification,
    EntityKind,
    Role,
    TicketType,
)
from vibesoar_contracts.inventory import ServiceCriticality
from vibesoar_contracts.suppressions import (
    Suppression,
    SuppressionApprovalStep,
    SuppressionDecision,
    SuppressionEnd,
    SuppressionFlag,
    SuppressionMatchOutcome,
    SuppressionRefusalReason,
    SuppressionRenew,
    SuppressionReview,
    SuppressionReviewDecision,
    SuppressionReviewReason,
    SuppressionReviewTrigger,
    SuppressionState,
    SuppressionSuspendAll,
    SuppressionSuspendAllResult,
    SuppressionWithdraw,
)
from vibesoar_contracts.workflows import is_closed_state
from vibesoar_db import models as db
from vibesoar_db.rls import system_writes
from vibesoar_policy import Action, Resource, ResourceKind, can
from vibesoar_policy.config.detection.compiled import SuppressionGuardrails
from vibesoar_policy.config.gate import owner_roles
from vibesoar_policy.suppressions import (
    Approver,
    CreatingTicket,
    Requester,
    approval_steps,
    check_renewal,
    check_request,
    outside_guardrails,
)

R = SuppressionRefusalReason
Step = SuppressionApprovalStep
DETECTION_CAPABILITIES: Final = (Capability.DETECTION, Capability.UEBA)


@dataclass(frozen=True)
class Loaded:
    row: db.Suppression
    ticket: tickets.LoadedTicket


def not_found() -> ApiError:
    return tickets.not_found()


def may_see(principal: Principal, ticket: tickets.LoadedTicket) -> bool:
    """A reader of the creating ticket (``suppression.read``), or an approver who decides
    (``suppression.approve``: the inbox lists them across teams)."""
    resource = ticket.resource
    return bool(
        can(principal, Action.SUPPRESSION_READ, resource)
        or can(principal, Action.SUPPRESSION_APPROVE, resource)
    )


async def load(
    session: AsyncSession,
    principal: Principal,
    suppression_id: str,
    now: datetime,
    *,
    for_update: bool = False,
) -> Loaded:
    """The suppression and its creating ticket, or 404 (never 403: nothing is revealed)."""
    statement = (
        select(db.Suppression)
        .where(db.Suppression.id == suppression_id)
        .execution_options(populate_existing=True)
    )
    if for_update:
        statement = statement.with_for_update()
    row = await session.scalar(statement)
    if row is None:
        raise not_found()
    ticket = await tickets.load(session, row.ticket_id, now)
    if ticket is None or not may_see(principal, ticket):
        raise not_found()
    return Loaded(row, ticket)


async def revision_row(
    session: AsyncSession, suppression_id: str, revision: int
) -> db.SuppressionRevision:
    """Every revision is written with its record, so a missing one is a broken row: it is
    answered as not found."""
    found = await session.scalar(
        select(db.SuppressionRevision).where(
            db.SuppressionRevision.suppression_id == suppression_id,
            db.SuppressionRevision.revision == revision,
        )
    )
    if found is None:
        raise not_found()
    return found


async def decisions(session: AsyncSession, suppression_id: str, revision: int) -> list[db.Approval]:
    return list(
        await session.scalars(
            select(db.Approval)
            .where(
                db.Approval.subject_type == ApprovalSubjectType.SUPPRESSION,
                db.Approval.subject_id == rules.subject_id(suppression_id, revision),
            )
            .order_by(db.Approval.step, db.Approval.decided_at)
        )
    )


async def in_detection_team(session: AsyncSession, principal: Principal) -> bool:
    if not principal.group_ids:
        return False
    found = await session.scalar(
        select(func.count())
        .select_from(db.AssignmentGroup)
        .where(
            db.AssignmentGroup.id.in_(sorted(principal.group_ids)),
            db.AssignmentGroup.capability.in_(DETECTION_CAPABILITIES),
        )
    )
    return bool(found)


def in_owner_team(principal: Principal, settings: ConfigApiSettings | None = None) -> bool:
    """ADR 0025 Q1: the SOC leads own ``detection``, so the SOC lead step is the owner's: a
    member of the domain's owner team (``owner_for``, a deployment setting from the IdP's
    groups, ``VIBESOAR_CONFIG_DETECTION_OWNER_GROUP``) who holds its owner role
    (``gate.DOMAIN_OWNER_ROLES``: ``soc_lead``). The same seam the owner approval of a
    ``detection`` version uses, no rule of its own."""
    owner = owner_for(settings or get_config_settings(), ConfigDomainId.DETECTION)
    roles = owner_roles(ConfigDomainId.DETECTION)
    return (
        owner.group in principal.group_ids and owner.role in roles and owner.role in principal.roles
    )


async def hidden_count(session: AsyncSession, suppression_id: str) -> int:
    return int(
        await session.scalar(
            select(func.count())
            .select_from(db.SuppressionMatch)
            .where(
                db.SuppressionMatch.suppression_id == suppression_id,
                db.SuppressionMatch.outcome == SuppressionMatchOutcome.SUPPRESSED,
            )
        )
        or 0
    )


def roles_of(values: Sequence[str]) -> frozenset[Role]:
    return frozenset(Role(v) for v in values if v in Role.__members__.values())


def raise_refusal(found: Refusal | None) -> None:
    if found is not None:
        raise found.error()


def soc_lead(principal: Principal) -> bool:
    return Role.SOC_LEAD in principal.roles


def date_of(moment: datetime) -> str:
    return moment.date().isoformat()


def preview_max(revision: db.SuppressionRevision) -> int:
    value = revision.preview.get("maxPerDay") if isinstance(revision.preview, dict) else None
    return value if isinstance(value, int) else 0


async def _activation_refusal(
    session: AsyncSession,
    loaded: Loaded,
    revision: db.SuppressionRevision,
    guardrails: SuppressionGuardrails,
    now: datetime,
) -> None:
    """Every guardrail again at the activation, with the activation as the start. The
    requester's right to update the ticket was decided at the request, so it holds here."""
    row = loaded.row
    ticket_row = loaded.ticket.row
    ticket = CreatingTicket(
        id=ticket_row.id,
        type=TicketType(ticket_row.type),
        capability=await _capability(session, ticket_row.assignment_group_id),
        classification=Classification(ticket_row.classification),
        may_update=True,
        closed=is_closed_state(ticket_row.type, ticket_row.state),
    )
    facts = await request_facts(
        session,
        Requester(revision.requested_by, roles_of(revision.requester_roles)),
        ticket,
        scope_of(row),
        row.outcome,
        revision.expires_at,
        starts_at=now,
        counted_self=True,
    )
    reasons = check_request(facts, guardrails, now)
    if reasons:
        raise refused(reasons)


async def _capability(session: AsyncSession, group_id: str | None) -> Capability | None:
    if group_id is None:
        return None
    found = await session.scalar(
        select(db.AssignmentGroup.capability).where(db.AssignmentGroup.id == group_id)
    )
    return None if found is None else Capability(found)


@dataclass(frozen=True)
class WaitingContext:
    """The revision a decision is about, who decided which step, and what it needs."""

    waiting: rules.Waiting | None
    number: int
    revision: db.SuppressionRevision
    done: dict[str, SuppressionApprovalStep]
    required: tuple[SuppressionApprovalStep, ...]
    rejected: bool


async def waiting_context(
    session: AsyncSession,
    row: db.Suppression,
    guardrails: SuppressionGuardrails | None,
    now: datetime,
) -> WaitingContext:
    """The steps a decision needs follow the state now, not at the request (FT-090, FT-R1):
    a renewal requested while active and decided after a review trigger or the kill switch
    suspended the suppression would resume it, so it needs the SOC lead step as a review
    does (Q3). Only a suspended record gains the step; a request (``requested``) is
    unchanged."""
    wait = rules.waiting(row.state, row.revision, row.pending_revision)
    number = wait.revision if wait is not None else row.revision
    revision = await revision_row(session, row.id, number)
    earlier = await decisions(session, row.id, number)
    done = {
        str(a.approver_id): rules.STEP_OF_NUMBER[a.step]
        for a in earlier
        if a.decision is ApprovalDecision.APPROVE
        and a.approver_id is not None
        and a.step in rules.STEP_OF_NUMBER
    }
    now_steps: tuple[SuppressionApprovalStep, ...] = ()
    if guardrails is not None:
        now_steps = approval_steps(
            scope_of(row),
            max(revision.expires_at - now, timedelta(0)),
            guardrails,
            service_tier=await service_tier(session, row.service_id),
            preview_per_day=preview_max(revision),
        )
    stored = rules.renewal_steps(row.state, steps_of(revision.approval_steps))
    required = rules.required_steps(stored, now_steps)
    rejected = any(a.decision is ApprovalDecision.REJECT for a in earlier)
    return WaitingContext(wait, number, revision, done, required, rejected)


async def decide(
    session: AsyncSession,
    principal: Principal,
    suppression_id: str,
    body: SuppressionDecision,
    now: datetime,
    *,
    guardrails: GuardrailsInForce | None = None,
    config: ConfigApiSettings | None = None,
) -> Suppression:
    """Decide one step of the waiting revision. ``decision_refusal`` already refuses a
    decision without guardrails or without a waiting revision; the check after it only
    narrows the types."""
    force = guardrails if guardrails is not None else in_force()
    loaded = await load(session, principal, suppression_id, now, for_update=True)
    row = loaded.row
    context = await waiting_context(session, row, force.guardrails, now)
    wait, number, revision = context.waiting, context.number, context.revision
    done, required = context.done, context.required
    facts = DecisionFacts(
        waiting=wait,
        revision=body.revision,
        step=body.step,
        scope_sha256=body.scope_sha256,
        preview_sha256=body.preview_sha256,
        expected_scope_sha256=revision.scope_sha256,
        expected_preview_sha256=revision.preview_sha256,
        required=required,
        done=done,
        creator_id=row.created_by,
        requester_id=revision.requested_by,
        approver=Approver(principal.user_id, principal.roles, done),
        may_approve=bool(can(principal, Action.SUPPRESSION_APPROVE, loaded.ticket.resource)),
        in_detection_team=await in_detection_team(session, principal),
        in_owner_team=in_owner_team(principal, config),
        scope=scope_of(row),
    )
    raise_refusal(rules.decision_refusal(facts, force.guardrails))
    if force.guardrails is None or wait is None:
        raise refuse(409, R.STATE_NOT_ALLOWED).error()
    approve = body.decision is ApprovalDecision.APPROVE
    approved = {*done.values(), body.step} if approve else set(done.values())
    final = approve and rules.activates(required, approved)
    if final:
        await _activation_refusal(session, loaded, revision, force.guardrails, now)
    await ensure_caller(session, principal)
    session.add(
        db.Approval(
            subject_type=ApprovalSubjectType.SUPPRESSION,
            subject_id=rules.subject_id(row.id, number),
            step=STEP_NUMBER[body.step],
            requested_by=revision.requested_by,
            approver_id=principal.user_id,
            decision=body.decision,
            note=body.note,
            decided_at=now,
        )
    )
    position = f"step {len(approved) if approve else len(approved) + 1} of {len(required)}"
    binding: dict[str, JsonValue] = {
        "step": body.step.value,
        "decision": body.decision.value,
        "requiredSteps": [s.value for s in required],
        "scopeSha256": revision.scope_sha256,
        "previewSha256": revision.preview_sha256,
        "guardrailsVersion": force.label,
        "renewal": wait.renewal,
    }
    if not approve:
        if wait.renewal:
            row.pending_revision = None
            event, verb = "suppression.renewal_rejected", "rejected the renewal of suppression"
        else:
            row.state = SuppressionState.REJECTED
            event, verb = "suppression.rejected", "rejected suppression"
        await session.flush()
        events.write(
            session,
            event,
            row,
            principal.user_id,
            verb=verb,
            obj=row.id,
            payload=binding,
            revision=number,
        )
        return await _answer(session, row)
    if final:
        if wait.renewal:
            row.revision = number
            row.renewals += 1
            row.expires_at = revision.expires_at
            row.starts_at = now
            row.pending_revision = None
            row.state = SuppressionState.ACTIVE
            row.review_reason = None
            row.reminded_expires_at = None
            event = "suppression.renewed"
            verb = "renewed suppression"
            obj = (
                f"{row.id} until {date_of(row.expires_at)} "
                f"(renewal {row.renewals} of {force.guardrails.max_renewals})"
            )
        else:
            row.state = SuppressionState.ACTIVE
            row.starts_at = now
            event = "suppression.approved"
            verb = "approved suppression"
            obj = f"{row.id} ({position}); active until {date_of(row.expires_at)}"
    else:
        event = "suppression.approved"
        verb = "approved suppression"
        missing = [s for s in required if s not in approved]
        obj = f"{row.id} ({position}); waiting for the {missing[0].value} step"
    await session.flush()
    events.write(
        session,
        event,
        row,
        principal.user_id,
        verb=verb,
        obj=obj,
        payload={**binding, "active": final},
        revision=number,
    )
    if not final:
        nxt = next(s for s in required if s not in approved)
        await events.notify_approvers(
            session,
            row,
            nxt,
            {row.created_by, revision.requested_by, *done, principal.user_id},
            principal.user_id,
        )
    return await _answer(session, row)


async def _answer(session: AsyncSession, row: db.Suppression) -> Suppression:
    await session.flush()
    await session.refresh(row)
    return to_contract(row)


async def _next_revision_number(session: AsyncSession, row: db.Suppression) -> int:
    """The next unused revision number: a rejected or withdrawn renewal keeps its row."""
    highest = await session.scalar(
        select(func.max(db.SuppressionRevision.revision)).where(
            db.SuppressionRevision.suppression_id == row.id
        )
    )
    return int(highest or row.revision) + 1


async def renew(
    session: AsyncSession,
    principal: Principal,
    suppression_id: str,
    body: SuppressionRenew,
    now: datetime,
    *,
    guardrails: GuardrailsInForce | None = None,
    max_rows: int | None = None,
) -> Suppression:
    force = guardrails if guardrails is not None else in_force()
    loaded = await load(session, principal, suppression_id, now, for_update=True)
    row = loaded.row
    if force.guardrails is None or force.label is None:
        raise refused([R.GUARDRAILS_UNAVAILABLE])
    if not can(principal, Action.SUPPRESSION_RENEW, loaded.ticket.resource):
        raise refuse(403, R.ROLE_CANNOT_CREATE).error()
    raise_refusal(
        rules.renew_refusal(
            row.state,
            row.pending_revision,
            check_renewal(row.state, row.expires_at, row.renewals, force.guardrails, now),
        )
    )
    scope = scope_of(row)
    facts = await request_facts(
        session,
        Requester(principal.user_id, principal.roles),
        await creating_ticket(session, principal, loaded.ticket),
        scope,
        row.outcome,
        body.expires_at,
        counted_self=True,
    )
    reasons = check_request(facts, force.guardrails, now)
    if reasons:
        raise refused(reasons)
    rows = max_rows if max_rows is not None else SuppressionApiSettings().preview_max_rows
    seen = await preview.compute(
        session, principal, scope, row.outcome, now, max_rows=rows, guardrails=force.guardrails
    )
    steps = rules.renewal_steps(row.state, steps_for(facts, force.guardrails, seen, now))
    seen = seen.model_copy(update={"approval_steps": list(steps)})
    await ensure_caller(session, principal)
    number = await _next_revision_number(session, row)
    session.add(
        db.SuppressionRevision(
            suppression_id=row.id,
            revision=number,
            scope=scope_json(scope),
            scope_sha256=scope_sha256(scope),
            outcome=row.outcome,
            expires_at=body.expires_at,
            preview=seen.model_dump(mode="json", by_alias=True),
            preview_sha256=seen.preview_sha256,
            guardrails_version=force.label,
            requested_by=principal.user_id,
            requested_at=now,
            approval_steps=[s.value for s in steps],
            requester_roles=sorted(r.value for r in principal.roles),
        )
    )
    await session.flush()
    row.pending_revision = number
    await session.flush()
    days = rules.days_between(now, body.expires_at)
    events.write(
        session,
        "suppression.renewal_requested",
        row,
        principal.user_id,
        verb="requested a renewal of suppression",
        obj=(
            f"{row.id} until {date_of(body.expires_at)} ({days} days, renewal "
            f"{row.renewals + 1} of {force.guardrails.max_renewals})"
        ),
        payload={
            "expiresAt": body.expires_at.isoformat(),
            "days": days,
            "scopeSha256": scope_sha256(scope),
            "previewSha256": seen.preview_sha256,
            "previewMatched": seen.matched,
            "approvalSteps": [s.value for s in steps],
            "guardrailsVersion": force.label,
        },
        revision=number,
    )
    await events.notify_approvers(
        session, row, Step.PEER, {principal.user_id, row.created_by}, principal.user_id
    )
    return await _answer(session, row)


async def end(
    session: AsyncSession,
    principal: Principal,
    suppression_id: str,
    body: SuppressionEnd,
    now: datetime,
) -> Suppression:
    loaded = await load(session, principal, suppression_id, now, for_update=True)
    row = loaded.row
    raise_refusal(
        rules.end_refusal(
            row.state,
            principal.user_id,
            row.created_by,
            may_end=bool(can(principal, Action.SUPPRESSION_END, loaded.ticket.resource)),
            soc_lead=soc_lead(principal),
        )
    )
    await ensure_caller(session, principal)
    before = row.state
    row.state = SuppressionState.ENDED
    row.review_reason = None
    row.pending_revision = None
    row.ended_by, row.ended_at, row.end_reason = principal.user_id, now, body.reason
    await session.flush()
    hidden = await hidden_count(session, row.id)
    events.write(
        session,
        "suppression.ended",
        row,
        principal.user_id,
        verb="ended suppression",
        obj=f"{row.id}; {hidden} signals suppressed",
        payload={"stateBefore": before.value, "suppressedCount": hidden, "reviewed": False},
    )
    return await _answer(session, row)


async def withdraw(
    session: AsyncSession,
    principal: Principal,
    suppression_id: str,
    body: SuppressionWithdraw,
    now: datetime,
) -> Suppression:
    """Withdraw the waiting request. Its note is optional and stays in the request body:
    nothing of it is stored."""
    del body
    loaded = await load(session, principal, suppression_id, now, for_update=True)
    row = loaded.row
    allowed = {row.created_by}
    if row.pending_revision is not None:
        pending = await revision_row(session, row.id, row.pending_revision)
        allowed.add(pending.requested_by)
    raise_refusal(
        rules.withdraw_refusal(row.state, row.pending_revision, principal.user_id, allowed)
    )
    number = row.pending_revision or row.revision
    if row.state is SuppressionState.REQUESTED:
        row.state = SuppressionState.WITHDRAWN
        event, verb = "suppression.withdrawn", "withdrew suppression"
    else:
        row.pending_revision = None
        event, verb = "suppression.renewal_withdrawn", "withdrew the renewal of suppression"
    await session.flush()
    events.write(session, event, row, principal.user_id, verb=verb, obj=row.id, revision=number)
    return await _answer(session, row)


async def _outside_now(
    session: AsyncSession, row: db.Suppression, guardrails: SuppressionGuardrails | None
) -> list[SuppressionRefusalReason]:
    """Why a resume would be outside the guardrails in force now (empty: it fits)."""
    if guardrails is None:
        return [R.GUARDRAILS_UNAVAILABLE]
    revision = await revision_row(session, row.id, row.revision)
    start = row.starts_at or row.created_at
    found = list(
        outside_guardrails(
            scope_of(row),
            row.outcome,
            roles_of(revision.requester_roles),
            start,
            row.expires_at,
            guardrails,
        )
    )
    tier = await service_tier(session, row.service_id)
    if await tier0_hosts(session, list(row.entity_ids)) or (tier is ServiceCriticality.TIER0):
        found.append(R.TIER0_SCOPE)
    return sorted(set(found), key=lambda r: list(R).index(r))


async def review(
    session: AsyncSession,
    principal: Principal,
    suppression_id: str,
    body: SuppressionReview,
    now: datetime,
    *,
    guardrails: GuardrailsInForce | None = None,
    config: ConfigApiSettings | None = None,
) -> Suppression:
    """Review a suspended suppression (Q3). A resume makes it hide again, so it takes what
    the SOC lead step takes (FT-090, FT-R3): a SOC lead of the detection owner team (Q1),
    never one whose own user entity the scope names (SG8). Ending it hides nothing: any SOC
    lead who is not the creator ends it, as before."""
    force = guardrails if guardrails is not None else in_force()
    loaded = await load(session, principal, suppression_id, now, for_update=True)
    row = loaded.row
    current = await revision_row(session, row.id, row.revision)
    raise_refusal(
        rules.reviewer_refusal(
            principal.user_id,
            {row.created_by, current.requested_by},
            may_review=bool(can(principal, Action.SUPPRESSION_REVIEW, loaded.ticket.resource)),
            soc_lead=soc_lead(principal),
        )
    )
    outside: list[SuppressionRefusalReason] = []
    if body.decision is SuppressionReviewDecision.RESUME:
        if not in_owner_team(principal, config):
            raise refuse(403, R.REVIEWER_LACKS_ROLE).error()
        if f"{EntityKind.USER.value}:{principal.user_id}" in row.entity_ids:
            raise refuse(403, R.SELF_SCOPE).error()
        outside = await _outside_now(session, row, force.guardrails)
    raise_refusal(rules.review_refusal(row.state, body.decision, row.expires_at, now, outside))
    await ensure_caller(session, principal)
    reason = row.review_reason
    row.reviewed_by, row.reviewed_at, row.review_note = principal.user_id, now, body.note
    if body.decision is SuppressionReviewDecision.RESUME:
        row.state = SuppressionState.ACTIVE
        row.review_reason = None
        event, verb = "suppression.resumed", "resumed suppression"
        obj = f"{row.id} after review; active until {date_of(row.expires_at)}"
    else:
        row.state = SuppressionState.ENDED
        row.review_reason = None
        row.pending_revision = None
        row.ended_by, row.ended_at, row.end_reason = principal.user_id, now, body.note
        event, verb = "suppression.ended", "ended suppression"
        obj = f"{row.id} after review"
    await session.flush()
    events.write(
        session,
        event,
        row,
        principal.user_id,
        verb=verb,
        obj=obj,
        payload={
            "reviewed": True,
            "reviewReason": None if reason is None else reason.value,
            "guardrailsVersion": force.label,
        },
    )
    return await _answer(session, row)


async def suspend_all(
    session: AsyncSession, principal: Principal, body: SuppressionSuspendAll, now: datetime
) -> SuppressionSuspendAllResult:
    """The kill switch (S4): every active suppression, whoever may read its ticket, stops
    hiding at once; one ``suppression.suspended`` per suppression, by the SOC lead. The
    reason is each suppression's ``suppression_reviews`` row (never in an event).

    ``dryRun`` (NFR-16): the same check and the same selection, without a lock and without
    a write; it names what a real call would suspend now, for the confirmation."""
    anywhere = Resource(kind=ResourceKind.TICKET, classification=Classification.INTERNAL)
    raise_refusal(
        rules.reviewer_refusal(
            principal.user_id,
            (),
            may_review=bool(can(principal, Action.SUPPRESSION_REVIEW, anywhere)),
            soc_lead=soc_lead(principal),
        )
    )
    if body.dry_run:
        async with system_writes(session):
            ids = await session.scalars(
                select(db.Suppression.id)
                .where(db.Suppression.state == SuppressionState.ACTIVE)
                .order_by(db.Suppression.id)
            )
            return SuppressionSuspendAllResult(suspended_ids=[str(i) for i in ids], dry_run=True)
    await ensure_caller(session, principal)
    suspended: list[str] = []
    async with system_writes(session):
        rows = list(
            await session.scalars(
                select(db.Suppression)
                .where(db.Suppression.state == SuppressionState.ACTIVE)
                .order_by(db.Suppression.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        for row in rows:
            row.state = SuppressionState.SUSPENDED
            row.review_reason = SuppressionReviewReason.SUSPENDED_ALL
            session.add(
                db.SuppressionReviewRecord(
                    suppression_id=row.id,
                    revision=row.revision,
                    trigger=SuppressionReviewTrigger.SUSPENDED_ALL,
                    trigger_ref=f"suspend_all:{now.isoformat()}"[:80],
                    triggered_by=principal.user_id,
                    note=body.reason,
                    triggered_at=now,
                )
            )
            await session.flush()
            events.write(
                session,
                "suppression.suspended",
                row,
                principal.user_id,
                verb="suspended suppression",
                obj=f"{row.id} (suspend all)",
                payload={"reviewReason": SuppressionReviewReason.SUSPENDED_ALL.value},
            )
            suspended.append(row.id)
    return SuppressionSuspendAllResult(suspended_ids=suspended)


async def flag(
    session: AsyncSession,
    principal: Principal,
    suppression_id: str,
    match_id: int,
    body: SuppressionFlag,
    now: datetime,
) -> Suppression:
    """A flagged match suspends the suppression for review at once (S4 trigger 2, Q3). A
    match of another suppression, or above the caller's clearance (RLS), is not found; a
    flag at the same moment by someone else is refused as already flagged."""
    loaded = await load(session, principal, suppression_id, now, for_update=True)
    row = loaded.row
    match = await session.scalar(
        select(db.SuppressionMatch).where(
            db.SuppressionMatch.id == match_id,
            db.SuppressionMatch.suppression_id == row.id,
        )
    )
    if match is None:
        raise not_found()
    ref = f"match:{match.id}"
    flagged = await session.scalar(
        select(func.count())
        .select_from(db.SuppressionReviewRecord)
        .where(
            db.SuppressionReviewRecord.suppression_id == row.id,
            db.SuppressionReviewRecord.trigger_ref == ref,
        )
    )
    raise_refusal(
        rules.flag_refusal(
            row.state,
            may_flag=bool(can(principal, Action.SUPPRESSION_FLAG_MATCH, loaded.ticket.resource)),
            already_flagged=bool(flagged),
        )
    )
    await ensure_caller(session, principal)
    try:
        async with session.begin_nested():
            session.add(
                db.SuppressionReviewRecord(
                    suppression_id=row.id,
                    revision=row.revision,
                    trigger=SuppressionReviewTrigger.FLAGGED,
                    trigger_ref=ref,
                    match_id=match.id,
                    triggered_by=principal.user_id,
                    note=body.note,
                    triggered_at=now,
                )
            )
    except IntegrityError:
        raise refuse(409, R.ALREADY_FLAGGED).error() from None
    row.state = SuppressionState.SUSPENDED
    row.review_reason = SuppressionReviewReason.REVIEW_REQUIRED
    await session.flush()
    events.write(
        session,
        "suppression.review_required",
        row,
        principal.user_id,
        verb="suspended suppression",
        obj=f"{row.id} for review: a match was flagged as relevant",
        payload={
            "trigger": SuppressionReviewTrigger.FLAGGED.value,
            "matchId": match.id,
            "reviewReason": SuppressionReviewReason.REVIEW_REQUIRED.value,
        },
    )
    await events.notify_review(session, row, principal.user_id)
    return await _answer(session, row)
