"""The activity note of each KNOTS Simple Identity Governance assessment (SM-012, S6).

The worker decides ``identity_sod`` and ``identity_jml`` and records each decision with
its ``decision.recorded`` audit event. This unit of the identity reconciler (every 5 s)
puts the result where the people working the item read it: one system note on the work
item per finished decision, with the verdict, the risk, the findings in plain words and
the producer ("KNOTS Simple Identity Governance, flow simple-sod v3"), or that the item
was not assessed (fail closed, risk high). One ``identity.assessment_recorded`` event
each: one activity entry, one audit record (ids, statuses, the flow version and the
entitlement ids of the findings; never contexts).

The requester view of the activity shows no system notes of this kind (only requester
entries and state changes), so a requester who asked for someone else learns nothing
about that person's entitlements here (portal README, "Segregation of duties").

Which decision was noted is kept with the item: ``AccessDetails.assessmentNoted`` for an
access request, the proposal record ``application:identity-proposal~<ticket>`` for a
joiner, mover or leaver. Only the newest finished decision of an item is noted, at most
:data:`BATCH` per pass (newest first); decisions finished longer than :data:`NOTE_WINDOW`
ago are left alone.
"""

from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from typing import Final, Literal

from pydantic import JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.identity import events
from vibesoar_api.identity.decisions import (
    LIFECYCLES,
    SIMPLE_NAME,
    VIA,
    Assessment,
    assessment_of,
)
from vibesoar_api.identity.store import Stored, dump
from vibesoar_api.portal import records
from vibesoar_contracts.decisions import DecisionStatus, Finding, Verdict
from vibesoar_contracts.enums import EntityKind
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_db import models as db
from vibesoar_db.models import Entity
from vibesoar_db.models import Ticket as TicketRow

NOTE_WINDOW: Final = timedelta(days=7)
BATCH: Final = 200
MAX_LISTED: Final = 6
PROPOSAL_RECORD: Final = "identity_proposal"

FALLBACK_WORDS: Final = {
    "no_flow": "no decision flow is in PROD",
    "ambiguous_flows": "two decision flows are in PROD",
    "run_failed": "the flow run failed",
    "no_record": "the flow gave no assessment",
    "record_rejected": "the flow's assessment was rejected",
    "skipped": "the flow skipped the item",
}

Unit = Callable[[str, Callable[[], Awaitable[None]]], Awaitable[None]]
"""The reconciler's isolation of one unit of work (a savepoint per item)."""


class ProposalRecord(Stored):
    """``application:identity-proposal~<ticket>``: the JML decision noted on the item."""

    object_type: Literal["identity_proposal"] = "identity_proposal"
    classification: Literal["internal"] = "internal"
    ticket_id: str
    noted_decision_id: str


def proposal_record_id(ticket_id: str) -> str:
    return f"{EntityKind.APPLICATION.value}:identity-proposal~{ticket_id.lower()}"


def _ids(findings: list[Finding], kind: str, key: str = "entitlementId") -> list[str]:
    found: list[str] = []
    for finding in findings:
        value = finding.fields.get(key)
        if finding.kind == kind and isinstance(value, str) and value not in found:
            found.append(value)
    return found


def _listed(ids: list[str]) -> str:
    shown = ", ".join(ids[:MAX_LISTED])
    more = len(ids) - MAX_LISTED
    return f"{shown} and {more} more" if more > 0 else shown


def producer(assessment: Assessment) -> str:
    ref = assessment.decided_by
    if ref is None:
        return SIMPLE_NAME
    return f"{SIMPLE_NAME}, flow {ref.flow_id} v{ref.version}"


def _not_assessed(assessment: Assessment, what: str) -> str:
    reason = assessment.fallback_reason
    why = FALLBACK_WORDS.get(reason.value, reason.value) if reason is not None else "unknown"
    return (
        f"{what} ({why}). Fail closed: verdict unknown, risk high; "
        f"decide without the flow's assessment"
    )


def sod_sentence(assessment: Assessment) -> str:
    """``verb`` + ``object`` of the note: "assessed the segregation of duties: ..."."""
    record = assessment.record
    what = "the segregation of duties of this request"
    if not assessment.by_flow or record is None:
        return _not_assessed(assessment, what)
    held: list[str] = []
    requested: list[str] = []
    for finding in record.findings:
        other = finding.fields.get("conflictsWith")
        if finding.kind == records.SOD_CONFLICT and isinstance(other, str):
            (held if "heldSince" in finding.fields else requested).append(other)
    parts = []
    if held:
        parts.append(f"conflicts with {_listed(held)} (held)")
    if requested:
        parts.append(f"conflicts with {_listed(requested)} (requested)")
    if record.verdict is Verdict.UNKNOWN:
        parts.append("the flow could not judge it")
    elif not parts:
        parts.append("no conflict")
    if _ids(record.findings, "privileged_entitlement"):
        parts.append("privileged entitlement")
    return (
        f"{what}: {'; '.join(parts)}. Verdict {record.verdict.value}, risk "
        f"{record.risk_class.value}. The approvers decide"
    )


def jml_sentence(assessment: Assessment, lifecycle: str) -> str:
    record = assessment.record
    what = f"the {lifecycle} proposal of this work item"
    if not assessment.by_flow or record is None:
        return _not_assessed(assessment, what)
    grants = _ids(record.findings, "grant_proposed")
    removals = _ids(record.findings, "removal_proposed")
    privileged = _ids(record.findings, "privileged_entitlement")
    parts = []
    if grants:
        parts.append(f"grant {_listed(grants)}")
    if removals:
        parts.append(f"remove {_listed(removals)}")
    if record.verdict is Verdict.UNKNOWN:
        parts.append("the flow could not judge it")
    elif not parts:
        parts.append("nothing to change")
    if privileged:
        parts.append(f"privileged: {_listed(privileged)}")
    return (
        f"{what}: {'; '.join(parts)}. Verdict {record.verdict.value}, risk "
        f"{record.risk_class.value}. Nothing is granted or removed until a person approves"
    )


def _payload(assessment: Assessment) -> dict[str, JsonValue]:
    record = assessment.record
    ref = assessment.decided_by
    payload: dict[str, JsonValue] = {
        "decisionId": str(assessment.decision_id),
        "point": assessment.point.value,
        "status": assessment.status.value,
        "fallbackReason": None
        if assessment.fallback_reason is None
        else assessment.fallback_reason.value,
        "flowId": None if ref is None else ref.flow_id,
        "version": None if ref is None else ref.version,
        "commitSha": None if ref is None else ref.commit_sha,
        "verdict": None if record is None else record.verdict.value,
        "riskClass": None if record is None else record.risk_class.value,
        "findingKinds": [] if record is None else list(sorted({f.kind for f in record.findings})),
    }
    if record is not None and assessment.point is DecisionPoint.IDENTITY_SOD:
        conflicts = _ids(record.findings, records.SOD_CONFLICT, "conflictsWith")
        payload["sodConflict"] = bool(conflicts)
        payload["sodConflictsWith"] = list(conflicts)
    elif record is not None:
        payload["grantIds"] = list(_ids(record.findings, "grant_proposed")[:50])
        payload["removalIds"] = list(_ids(record.findings, "removal_proposed")[:50])
    return payload


def _emit(session: AsyncSession, assessment: Assessment, sentence: str) -> None:
    verb = "assessed" if assessment.by_flow else "could not assess"
    events.emit_identity_event(
        session,
        events.ASSESSMENT_RECORDED,
        ticket_id=assessment.ticket_id,
        aggregate_id=str(assessment.decision_id),
        actor_id=None,
        verb=verb,
        object_=sentence,
        payload=_payload(assessment),
        via=VIA,
        via_label=producer(assessment),
    )


async def _note_sod(session: AsyncSession, assessment: Assessment) -> bool:
    entity = await session.scalar(
        select(Entity)
        .where(
            Entity.id == records.request_record_id(assessment.ticket_id),
            Entity.kind == EntityKind.APPLICATION,
        )
        .with_for_update()
    )
    if entity is None:
        return False
    try:
        details = records.AccessDetails.model_validate(entity.attributes)
    except ValidationError:
        return False
    if details.ticket_id != assessment.ticket_id:
        return False
    noted = str(assessment.decision_id)
    if details.assessment_noted == noted:
        return False
    _emit(session, assessment, sod_sentence(assessment))
    entity.attributes = {**entity.attributes, "assessmentNoted": noted}
    return True


async def _note_jml(session: AsyncSession, assessment: Assessment) -> bool:
    ticket = await session.get(TicketRow, assessment.ticket_id)
    lifecycle = LIFECYCLES.get(ticket.type) if ticket is not None else None
    if lifecycle is None:
        return False
    record_id = proposal_record_id(assessment.ticket_id)
    entity = await session.scalar(select(Entity).where(Entity.id == record_id).with_for_update())
    noted = str(assessment.decision_id)
    if entity is not None:
        try:
            existing = ProposalRecord.model_validate(entity.attributes)
        except ValidationError:
            existing = None
        if existing is not None and existing.noted_decision_id == noted:
            return False
    _emit(session, assessment, jml_sentence(assessment, lifecycle))
    attributes = dump(ProposalRecord(ticket_id=assessment.ticket_id, noted_decision_id=noted))
    await session.execute(
        insert(Entity)
        .values(
            id=record_id,
            kind=EntityKind.APPLICATION,
            display_name=f"Proposal {assessment.ticket_id}",
            attributes=attributes,
            sources=[],
        )
        .on_conflict_do_update(index_elements=[Entity.id], set_={"attributes": attributes})
    )
    return True


async def note_assessments(session: AsyncSession, now: datetime, isolated: Unit) -> int:
    """Write the note of every finished identity decision not noted yet (system scope,
    the reconciler's transaction). Returns how many notes were written."""
    rows = await session.scalars(
        select(db.Decision)
        .where(
            db.Decision.point.in_([DecisionPoint.IDENTITY_SOD, DecisionPoint.IDENTITY_JML]),
            db.Decision.testing.is_(False),
            db.Decision.status != DecisionStatus.PENDING,
            db.Decision.decided_at >= now - NOTE_WINDOW,
        )
        .order_by(db.Decision.decided_at.desc(), db.Decision.id.desc())
        .limit(BATCH)
    )
    newest: dict[tuple[DecisionPoint, str], Assessment] = {}
    for row in rows:
        assessment = assessment_of(row)
        if assessment is not None:
            newest.setdefault((assessment.point, assessment.ticket_id), assessment)
    written = 0
    for assessment in newest.values():

        async def unit(found: Assessment = assessment) -> None:
            nonlocal written
            if found.point is DecisionPoint.IDENTITY_SOD:
                done = await _note_sod(session, found)
            else:
                done = await _note_jml(session, found)
            written += int(done)

        await isolated(f"assessment:{assessment.point.value}", unit)
    return written


__all__ = [
    "NOTE_WINDOW",
    "ProposalRecord",
    "jml_sentence",
    "note_assessments",
    "producer",
    "proposal_record_id",
    "sod_sentence",
]
