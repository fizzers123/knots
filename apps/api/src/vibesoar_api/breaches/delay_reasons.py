"""The reasons for the delay of a submission made late after it was sent (AN-081).

A submission recorded after a legal deadline (``statutory``) states its reasons at once
(``compliance``, 422 ``delay_reason_required``, ADR 0028 PD5); that reason stays the one
given at recording, and such a submission is never asked again. A submission sent **on
time** carries none. When an approved correction of awareness (AN-060) puts its due time
before it, or a ``compliance`` version with a shorter rule does, it is late now: the
regulator reading the record (FINMA, DORA, the FADP and GDPR Art. 33(1)) expects the reason
for the late report, so the controller's DPO team gives it afterwards.

- **Never an update.** The submission stays as sent; the reason is a row of its own
  (``breach_delay_reasons``, migration 0067, append-only): the submission, the due time it
  explains, the correction of awareness in force when it was given (``NULL`` when none
  was), the text and its SHA-256 of ``{ticketId, submissionId, dueAt, reason}``.
- **Computed, never stored.** A submission is *late, reason missing* when it met its
  statutory deadline after the due time in force, was sent without reasons, and no reason
  covers that due time. A reason given for a due time covers that due time and every later
  one: a correction that moves the due time earlier again lengthens the delay the reason
  explained, so it asks again (the first reason stays, in history); a submission on time
  again needs none. Closing waits for every reason (``delay_reason_missing``, ``workflow``).
- **Not asked:** a clock a notice met (the data-subject clocks, GDPR Art. 34 and FADP
  Art. 24(4): no reasoned-delay duty), a ``target`` (the bank's own), a follow-up phase
  that a later submission of the same rule records.
- **Who:** ``ticket.update`` on the breach, the right that records a submission (the
  controller's DPO team); one person, as for the reason given at recording: it states a
  fact, and the correction behind it was decided under four-eyes. In any state, a closed
  breach too: giving a reason corrects nothing.
- **CID:** the text reads ``[CID masked]`` on a ``cid`` breach without ``cid.reveal``; it
  never enters an event, an audit record or an activity entry (its SHA-256 only).
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.breaches import events, text
from vibesoar_api.breaches.obligations import breach_obligations
from vibesoar_api.breaches.records import Breach, conflict, digest
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_compliance import Catalog, RegimeDocument
from vibesoar_contracts.breaches import (
    MAX_DISCOVERY_RECORDS,
    MIN_DELAY_REASON,
    BreachDelayReason,
    BreachDelayReasonCreate,
    BreachLateSubmission,
)
from vibesoar_contracts.compliance import DeadlineKind, ReportingObligation, Submission
from vibesoar_contracts.enums import AssessmentStatus, ErrorCode
from vibesoar_db.models import BreachDelayReasonRow as ReasonRow
from vibesoar_db.models import TicketDiscoveredCorrection as CorrectionRow
from vibesoar_policy import CID_MASK, Action

FIELD: Final = "reason"


def delay_sha256(ticket_id: str, submission_id: str, due_at: datetime, reason: str) -> str:
    """Of ``{"ticketId", "submissionId", "dueAt", "reason"}`` (the time in UTC, ISO 8601):
    the reason, the submission and the due time it explains, fixed together."""
    return digest(
        {
            "ticketId": ticket_id,
            "submissionId": submission_id,
            "dueAt": due_at.astimezone(UTC).isoformat(),
            "reason": reason,
        }
    )


def _check(row: ReasonRow) -> None:
    if delay_sha256(row.ticket_id, str(row.submission_id), row.due_at, row.reason) != row.sha256:
        raise conflict("hash_mismatch", "A stored breach record no longer matches its hash")


@dataclass(frozen=True)
class LateSubmission:
    """A submission sent without reasons that is late now, or has reasons given afterwards."""

    regime: RegimeDocument
    submission: Submission
    due_at: datetime
    late: bool
    reasons: Sequence[ReasonRow]
    """Newest first."""

    @property
    def submission_id(self) -> str:
        return self.submission.id

    @property
    def covering(self) -> ReasonRow | None:
        """The newest reason given for this due time or an earlier one."""
        return next((r for r in self.reasons if r.due_at <= self.due_at), None)

    @property
    def reason_missing(self) -> bool:
        return self.late and self.covering is None


async def reason_rows(session: AsyncSession, ticket_id: str) -> list[ReasonRow]:
    """Every reason given on the breach, newest first by the append order ``seq`` (also
    within one transaction), each checked against its hash."""
    rows = list(
        await session.scalars(
            select(ReasonRow).where(ReasonRow.ticket_id == ticket_id).order_by(ReasonRow.seq.desc())
        )
    )
    for row in rows:
        _check(row)
    return rows


async def late_submissions(
    session: AsyncSession,
    ticket_id: str,
    obligations: Sequence[tuple[RegimeDocument, ReportingObligation]],
) -> list[LateSubmission]:
    """Per statutory deadline of an applying regime met by a submission sent without
    reasons: that submission, when it is late now or has reasons given afterwards."""
    given: dict[str, list[ReasonRow]] = {}
    for row in await reason_rows(session, ticket_id):
        given.setdefault(str(row.submission_id), []).append(row)
    found: list[LateSubmission] = []
    for doc, item in obligations:
        if item.assessment.status is not AssessmentStatus.APPLIES:
            continue
        for deadline in item.deadlines:
            if (
                deadline.kind is not DeadlineKind.STATUTORY
                or deadline.due_at is None
                or deadline.met_at is None
                or deadline.not_required is not None
            ):
                continue
            first = next((s for s in item.submissions if s.rule_id == deadline.rule_id), None)
            if first is None or first.submitted_at != deadline.met_at or first.delay_reason:
                continue
            reasons = given.get(first.id, [])
            late = first.submitted_at > deadline.due_at
            if late or reasons:
                found.append(LateSubmission(doc, first, deadline.due_at, late, reasons))
    return found


async def _corrected_at(session: AsyncSession, ids: set[UUID]) -> dict[UUID, datetime]:
    if not ids:
        return {}
    rows = await session.execute(
        select(CorrectionRow.id, CorrectionRow.corrected_at).where(CorrectionRow.id.in_(ids))
    )
    return {row_id: at for row_id, at in rows}


async def late_view(
    session: AsyncSession, breach: Breach, catalog: Catalog, *, masked: bool
) -> list[BreachLateSubmission]:
    """The ``lateSubmissions`` of ``getBreachDiscovery``: oldest submission first."""
    obligations = await breach_obligations(session, breach.ticket, catalog)
    late = await late_submissions(session, breach.id, obligations)
    corrected = await _corrected_at(
        session, {r.correction_id for s in late for r in s.reasons if r.correction_id}
    )
    late.sort(key=lambda s: (s.submission.submitted_at, s.submission_id))
    return [
        BreachLateSubmission(
            submission_id=s.submission_id,
            regime_id=s.regime.id,
            rule_id=s.submission.rule_id,
            submitted_at=s.submission.submitted_at,
            due_at=s.due_at,
            late=s.late,
            reason_missing=s.reason_missing,
            reasons=[
                BreachDelayReason(
                    id=str(r.id),
                    due_at=r.due_at,
                    reason=CID_MASK if masked else r.reason,
                    sha256=r.sha256,
                    given_by=r.given_by,
                    given_at=r.created_at,
                    corrected_at=(
                        None if r.correction_id is None else corrected.get(r.correction_id)
                    ),
                )
                for r in s.reasons[:MAX_DISCOVERY_RECORDS]
            ],
        )
        for s in late[:MAX_DISCOVERY_RECORDS]
    ]


def _not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Submission not found")


async def _correction_in_force(session: AsyncSession, ticket_id: str) -> CorrectionRow | None:
    return await session.scalar(
        select(CorrectionRow)
        .where(CorrectionRow.ticket_id == ticket_id)
        .order_by(CorrectionRow.created_at.desc(), CorrectionRow.id.desc())
        .limit(1)
    )


async def give_reason(
    session: AsyncSession,
    principal: Principal,
    breach: Breach,
    body: BreachDelayReasonCreate,
    catalog: Catalog,
) -> None:
    """``giveBreachDelayReason``: one reason for one late submission, bound to the due time
    the person saw. The same reason for the same due time again changes nothing."""
    authorize(principal, Action.TICKET_UPDATE, breach.ticket.resource)
    obligations = await breach_obligations(session, breach.ticket, catalog)
    submission_id = str(body.submission_id)
    if not any(s.id == submission_id for _, item in obligations for s in item.submissions):
        raise _not_found()
    late = await late_submissions(session, breach.id, obligations)
    found = next((s for s in late if s.submission_id == submission_id and s.late), None)
    if found is None:
        raise conflict(
            "delay_reason_not_needed",
            "This submission is on time, or it was sent with its reasons for the delay",
        )
    if body.due_at != found.due_at:
        raise conflict("due_moved", "The due time moved since you looked: read it again")
    reason = text.normalise(body.reason, FIELD)
    text.refuse_cid_patterns(reason, FIELD)
    if len(reason) < MIN_DELAY_REASON:
        raise text.invalid(FIELD, "too_short", "Give the reasons in at least 20 characters")
    sha256 = delay_sha256(breach.id, submission_id, found.due_at, reason)
    covering = found.covering
    if covering is not None:
        same_reason_again = covering.sha256 == sha256
        if same_reason_again:
            return
        raise conflict(
            "delay_reason_given", "The reasons for this delay are given: they are never replaced"
        )
    correction = await _correction_in_force(session, breach.id)
    await ensure_caller(session, principal)
    row = ReasonRow(
        ticket_id=breach.id,
        submission_id=body.submission_id,
        correction_id=None if correction is None else correction.id,
        due_at=found.due_at,
        reason=reason,
        sha256=sha256,
        given_by=principal.user_id,
    )
    session.add(row)
    await session.flush()
    doc = found.regime
    rule_id = found.submission.rule_id
    rule = next((r.name for r in doc.regime.deadlines if r.id == rule_id), rule_id)
    events.emit(
        session,
        events.DELAY_REASON_GIVEN,
        breach.id,
        principal.user_id,
        {
            "verb": "gave",
            "object": (
                f"the reasons for the delay of the {rule} to {doc.regime.authority}, "
                "late after it was sent"
            )[:500],
            "delayReasonId": str(row.id),
            "submissionId": submission_id,
            "regimeId": doc.id,
            "ruleId": rule_id,
            "submittedAt": found.submission.submitted_at.isoformat(),
            "dueAt": found.due_at.isoformat(),
            "correctionId": None if correction is None else str(correction.id),
            "reasonSha256": events.sha256(reason),
            "sha256": sha256,
        },
    )
