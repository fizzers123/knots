"""The lint waiver's steps, for every kind of version (AN-071).

- ``get*Lint`` (the version's read right): the report, findings with their fix and every
  waiver request and decision of the version, newest first (its history of the waiver).
- ``request*LintWaiver`` (the deploy right and ``platform_admin``): one blocking, waivable
  finding of the version in TEST, a reason and an expiry of at most 90 days. 409
  ``not_in_test``, ``lint_unavailable``, ``lint_finding_missing``, ``lint_not_blocking``,
  ``lint_not_waivable``, ``lint_expiry_invalid``, ``justification_missing``,
  ``waiver_exists``.
- ``decide*LintWaiver`` (the promotion right): approve or reject with a note, by someone
  who passes the version's four eyes and is not the requester. 403
  ``own_waiver_request``, ``own_commit``, ``own_contribution``, ``own_deployment``,
  ``promoter_not_admin``, ``author_not_admin``, ``no_rule``; 409 ``waiver_decided``,
  ``waiver_stale``, ``waiver_expired``, ``lint_unavailable``.

Each step writes **one** outbox event (one audit record) and no activity entry: a version is
no work item (BD-001; this supersedes the backlog's "one activity entry", as for the read
shadow waiver of AN-048). The record carries ids, the content hash, the rule, the location
and the SHA-256 of the reason or note, never their text. The steps are refused before
anything is written.
"""

import uuid
from datetime import datetime
from typing import Final

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.content_lint import facts as lint_facts
from vibesoar_api.content_lint import waivers
from vibesoar_api.content_lint.subjects import Target
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_contracts.enums import ErrorCode, Role
from vibesoar_contracts.lint import (
    AUDIT_LINT_WAIVER_DECIDED,
    AUDIT_LINT_WAIVER_REQUESTED,
    LintRefusal,
    LintReport,
    LintWaiver,
    LintWaiverDecision,
    LintWaiverRequest,
)
from vibesoar_contracts.notebooks import ShadowWaiverDecisionKind, ShadowWaiverStatus
from vibesoar_db import models as db
from vibesoar_policy.active import active_policy
from vibesoar_policy.lint import waiver_decision_refusal, waiver_request_refusal
from vibesoar_policy.model import Action

L = LintRefusal
FORBIDDEN: Final = frozenset(
    {
        L.NO_RULE,
        L.OWN_WAIVER_REQUEST,
        L.OWN_COMMIT,
        L.OWN_CONTRIBUTION,
        L.OWN_DEPLOYMENT,
        L.PROMOTER_NOT_ADMIN,
        L.AUTHOR_NOT_ADMIN,
    }
)
"""Refusals about who the caller is: 403. Every other refusal is 409."""


def refuse(refusal: LintRefusal, what: str) -> ApiError:
    message = f"{what} refused: {refusal.value}"
    if refusal in FORBIDDEN:
        return ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": refusal.value})
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": refusal.value})


def has_rule(principal: Principal, action: Action) -> bool:
    """A role of the caller holds ``action`` in the active policy (deny by default)."""
    rules = active_policy().rules
    return any(action in rules.get(role, {}) for role in principal.roles)


def require(principal: Principal, action: Action) -> None:
    if not has_rule(principal, action):
        raise refuse(L.NO_RULE, "Lint")


async def report(
    session: AsyncSession, principal: Principal, target: Target, now: datetime
) -> LintReport:
    require(principal, target.read)
    return await lint_facts.report(
        session,
        subject_kind=target.kind,
        subject_id=target.subject_id,
        version=target.version,
        version_ref=target.version_ref,
        inputs=target.inputs,
        now=now,
        excluded=target.excluded,
        in_test=target.in_test,
    )


def _payload(target: Target, waiver: db.LintWaiver) -> dict[str, JsonValue]:
    """Ids, versions, hashes, the rule and the location: never the reason or the note."""
    return {
        **target.base,
        "subjectKind": target.kind.value,
        "subjectId": target.subject_id,
        "version": target.version,
        "versionRef": target.version_ref,
        "waiverId": str(waiver.id),
        "contentSha256": waiver.content_sha256,
        "ruleId": waiver.rule_id,
        "location": waiver.location,
        "expiresAt": waiver.expires_at.isoformat(),
        "requestedBy": waiver.requested_by,
        "reasonSha256": waivers.sha256(waiver.reason),
    }


async def _view(
    session: AsyncSession, target: Target, row: db.LintWaiver, now: datetime
) -> LintWaiver:
    facts = await lint_facts.lint_facts(
        session, version_ref=target.version_ref, inputs=target.inputs, now=now
    )
    return waivers.view(row, facts)


async def request_waiver(
    session: AsyncSession,
    principal: Principal,
    target: Target,
    body: LintWaiverRequest,
    now: datetime,
) -> LintWaiver:
    """A waiver request of one finding of the version in TEST."""
    require(principal, target.deploy)
    if Role.PLATFORM_ADMIN not in principal.roles:
        raise refuse(L.NO_RULE, "Lint waiver")
    if not target.in_test:
        raise refuse(L.NOT_IN_TEST, "Lint waiver")
    facts = await lint_facts.lint_facts(
        session, version_ref=target.version_ref, inputs=target.inputs, now=now
    )
    refusal = waiver_request_refusal(
        facts,
        content_sha256=body.content_sha256,
        rule_id=body.rule_id,
        location=body.location,
        reason=body.reason,
        expires_at=body.expires_at,
    )
    if refusal is not None:
        raise refuse(refusal, "Lint waiver")
    await ensure_caller(session, principal)
    row = db.LintWaiver(
        id=uuid.uuid4(),
        subject_kind=target.kind.value,
        subject_id=target.subject_id,
        version=target.version,
        version_ref=target.version_ref,
        content_sha256=body.content_sha256,
        rule_id=body.rule_id,
        location=body.location,
        requested_by=principal.user_id,
        requested_at=now,
        expires_at=body.expires_at,
        reason=body.reason,
        status=ShadowWaiverStatus.REQUESTED.value,
        decision_note="",
    )
    savepoint = await session.begin_nested()
    session.add(row)
    try:
        await session.flush()
    except IntegrityError:
        await savepoint.rollback()
        raise refuse(L.WAIVER_EXISTS, "Lint waiver") from None
    await savepoint.commit()
    emit(
        session,
        event_type=AUDIT_LINT_WAIVER_REQUESTED,
        aggregate_type=target.aggregate_type,
        aggregate_id=target.aggregate_id,
        actor_id=principal.user_id,
        payload=_payload(target, row),
    )
    await session.flush()
    return await _view(session, target, row, now)


async def decide_waiver(
    session: AsyncSession,
    principal: Principal,
    target: Target,
    waiver_id: str,
    body: LintWaiverDecision,
    now: datetime,
) -> LintWaiver:
    """The second person's decision."""
    require(principal, target.promote)
    row = await session.scalar(
        select(db.LintWaiver)
        .where(
            db.LintWaiver.id == uuid.UUID(waiver_id),
            db.LintWaiver.version_ref == target.version_ref,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "Lint waiver not found")
    facts = await lint_facts.lint_facts(
        session, version_ref=target.version_ref, inputs=target.inputs, now=now
    )
    approve = body.decision is ShadowWaiverDecisionKind.APPROVE
    refusal = waiver_decision_refusal(
        facts,
        waivers.facts_of(row),
        decider=principal.user_id,
        approve=approve,
        note=body.note,
        four_eyes=target.four_eyes,
    )
    if refusal is not None:
        raise refuse(refusal, "Lint waiver decision")
    await ensure_caller(session, principal)
    row.status = (ShadowWaiverStatus.APPROVED if approve else ShadowWaiverStatus.REJECTED).value
    row.decided_by, row.decided_at = principal.user_id, now
    row.decision_note = body.note
    await session.flush()
    emit(
        session,
        event_type=AUDIT_LINT_WAIVER_DECIDED,
        aggregate_type=target.aggregate_type,
        aggregate_id=target.aggregate_id,
        actor_id=principal.user_id,
        payload={
            **_payload(target, row),
            "decision": body.decision.value,
            "decidedBy": principal.user_id,
            "noteSha256": waivers.sha256(body.note),
        },
    )
    await session.flush()
    return await _view(session, target, row, now)


__all__ = ["decide_waiver", "refuse", "report", "request_waiver"]
