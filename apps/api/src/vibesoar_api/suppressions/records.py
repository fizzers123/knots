"""The suppression rows as contract models, and a scope as canonical JSON (FT-030)."""

import hashlib
import json
from typing import Final

from pydantic import JsonValue, ValidationError

from vibesoar_contracts.enums import ApprovalDecision
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import (
    Suppression,
    SuppressionApprovalStep,
    SuppressionApprovalView,
    SuppressionDetectionKey,
    SuppressionMatchDay,
    SuppressionMatchRecord,
    SuppressionPreview,
    SuppressionRevisionView,
    SuppressionScope,
)
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import Suppression as SuppressionRow
from vibesoar_db.models import SuppressionMatch as MatchRow
from vibesoar_db.models import SuppressionMatchDay as MatchDayRow
from vibesoar_db.models import SuppressionRevision as SuppressionRevisionRow

STEP_BY_NUMBER: Final = {1: SuppressionApprovalStep.PEER, 2: SuppressionApprovalStep.SOC_LEAD}


def scope_of(row: SuppressionRow) -> SuppressionScope:
    return SuppressionScope(
        source_id=row.source_id,
        kinds=[SignalKind(k) for k in row.kinds],
        severities=[SignalSeverity(s) for s in row.severities],
        detection=SuppressionDetectionKey(
            category=row.detection_category,
            title=row.detection_title,
            title_prefix=row.detection_title_prefix,
            rule_id=row.detection_rule_id,
        ),
        entities=list(row.entity_ids),
        service_id=row.service_id,
    )


def to_contract(row: SuppressionRow) -> Suppression:
    return Suppression(
        id=row.id,
        revision=row.revision,
        state=row.state,
        ticket_id=row.ticket_id,
        created_by=row.created_by,
        created_at=row.created_at,
        reason=row.reason,
        scope=scope_of(row),
        width=row.width,
        outcome=row.outcome,
        starts_at=row.starts_at,
        expires_at=row.expires_at,
        renewals=row.renewals,
        guardrails_version=row.guardrails_version,
        classification=row.classification,
        review_reason=row.review_reason,
        ended_by=row.ended_by,
        ended_at=row.ended_at,
        end_reason=row.end_reason,
        reviewed_by=row.reviewed_by,
        reviewed_at=row.reviewed_at,
        review_note=row.review_note,
        pending_revision=row.pending_revision,
    )


def scope_json(scope: SuppressionScope) -> dict[str, JsonValue]:
    """The scope as the revision stores it: camelCase, every key written out."""
    value: dict[str, JsonValue] = json.loads(scope.model_dump_json(by_alias=True))
    return value


def scope_sha256(scope: SuppressionScope) -> str:
    """SHA-256 of the canonical JSON of the scope: approvals bind to it (ADR 0025 S5)."""
    text = json.dumps(scope_json(scope), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def steps_of(values: list[str]) -> list[SuppressionApprovalStep]:
    return [SuppressionApprovalStep(v) for v in values]


def preview_of(value: object) -> SuppressionPreview | None:
    """The stored preview, ``None`` when absent or no longer readable (never fails a read)."""
    if not isinstance(value, dict):
        return None
    try:
        return SuppressionPreview.model_validate(value)
    except ValidationError:
        return None


def revision_view(row: SuppressionRevisionRow) -> SuppressionRevisionView:
    return SuppressionRevisionView(
        revision=row.revision,
        scope_sha256=row.scope_sha256,
        preview_sha256=row.preview_sha256,
        expires_at=row.expires_at,
        guardrails_version=row.guardrails_version,
        requested_by=row.requested_by,
        requested_at=row.requested_at,
        approval_steps=steps_of(row.approval_steps),
        preview=preview_of(row.preview),
    )


def approval_view(row: ApprovalRow) -> SuppressionApprovalView | None:
    """One decision on a revision (subject ``SUP-<n>:<revision>``), or ``None`` for a row
    that is not one (never raised: an unreadable row is left out)."""
    _, _, revision = row.subject_id.partition(":")
    step = STEP_BY_NUMBER.get(row.step)
    if (
        not revision.isdigit()
        or step is None
        or row.decision is None
        or row.approver_id is None
        or row.decided_at is None
    ):
        return None
    return SuppressionApprovalView(
        revision=int(revision),
        step=step,
        approver_id=row.approver_id,
        decision=ApprovalDecision(row.decision),
        note=row.note[:500],
        decided_at=row.decided_at,
    )


def match_day_view(row: MatchDayRow) -> SuppressionMatchDay:
    return SuppressionMatchDay(
        day=row.day,
        suppressed=row.suppressed,
        downgraded=row.downgraded,
        joined_open_case=row.joined_open_case,
        canary_not_suppressed=row.canary_not_suppressed,
        first_match_at=row.first_match_at,
        last_match_at=row.last_match_at,
        digest_sha256=row.digest_sha256,
        noted_at=row.noted_at,
    )


def match_view(row: MatchRow, *, flagged: bool) -> SuppressionMatchRecord:
    return SuppressionMatchRecord(
        id=row.id,
        suppression_id=row.suppression_id,
        revision=row.revision,
        signal_id=None if row.signal_id is None else str(row.signal_id),
        source_id=row.source_id,
        kind=row.kind,
        severity=row.severity,
        observed_at=row.observed_at,
        matched_at=row.matched_at,
        entity_ids=list(row.entity_ids)[:100],
        classification=row.classification,
        outcome=row.outcome,
        ticket_id=row.ticket_id,
        flagged=flagged,
    )


def scope_from_revision(row: SuppressionRevisionRow) -> SuppressionScope:
    return SuppressionScope.model_validate(row.scope)
