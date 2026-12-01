"""Reporting obligations: assessment, clocks, drafts and recorded submissions.

Regimes come from the catalog (data). ``reporting_obligations`` holds the human decision
and the ``classified`` anchor, ``report_submissions`` the submissions a person made to
the authority outside KNOTS. Neither table has row level security, so every function
here expects a ticket the caller may already read (``tickets.service.require_readable``).

A submission of a ``statutory`` rule recorded after its due time states the reasons for
the delay (``422 delay_reason_required``; GDPR Art. 33(1) for the privacy regimes, ADR 0028
PD5), for **every** regime (AN-051: FINMA, ISG and DORA too); a reason of whitespace only
counts as none. Submissions to a regime of the privacy family (``data_breach``, AN-011)
also need an approved draft for the rule (``409 draft_not_approved``, asked through
``privacy.breach_records()``, answered by AN-013's breach store).

**The data-subject clocks** (AN-059): on a breach, a clock the regime data marks
``satisfiedByNotice`` (:func:`met_by_notice`) of a regime decided as applying is **met** at
the first notice recorded as sent (late when that is after its due time), or **not
required** (``notRequired``) while the signed-off revision decides that nobody is informed
(``privacy.NoticeState``): the obligation, the overview and the breach register show it so,
as the breach's closure counts it. Nothing is stored: a later revision lapses the
dispensation and the clock runs again with the due time its anchors give, never a later one.
Where the breach masks its dates for the reader, the dispensation's ``decidedAt`` (the
breach's sign-off time) is withheld (``null``) and named in ``maskedFields``, unless the
reader signed it off (AN-110, ``privacy.BreachRecords.withholds_dispensation_time``).

Work items tagged ``testing`` (canaries, LIVE L9) have no reporting obligation at all
(``vibesoar_policy.testing.reporting_applies``): no regime applies to them, they have no
deadline in the overview, and no decision, draft or submission can be recorded for them.
"""

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from pydantic import JsonValue, ValidationError
from sqlalchemy import ColumnElement, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz.serializers import may_reveal_cid
from vibesoar_api.compliance.graph import ticket_facts
from vibesoar_api.compliance.privacy import NoticeState, breach_records, is_privacy_regime
from vibesoar_api.compliance.versions import started_catalogs
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.events import emit_ticket_event
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_api.tickets.service import CLOSED_STATES, LoadedTicket, scan
from vibesoar_compliance import (
    Anchors,
    Catalog,
    DecisionError,
    RegimeDocument,
    SubmissionTime,
    TicketFacts,
    build_draft,
    decide,
    pending,
    suggest,
)
from vibesoar_compliance.config.in_flight import in_flight_deadlines
from vibesoar_compliance.config.vocabulary import PRIVACY_TYPE
from vibesoar_contracts.compliance import (
    Assessment,
    AssessmentDecision,
    ComputedDeadline,
    DeadlineDispensation,
    DeadlineKind,
    DeadlineOverviewItem,
    DeadlineOverviewMaskedField,
    ObligationMaskedField,
    ReportDraft,
    ReportingObligation,
    Submission,
    SubmissionCreate,
)
from vibesoar_contracts.enums import AssessmentStatus, Classification, DeadlineAnchor, ErrorCode
from vibesoar_db.models import ReportingObligation as ObligationRow
from vibesoar_db.models import ReportSubmission as SubmissionRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketTag
from vibesoar_policy import CID_MASK, mask_fields
from vibesoar_policy.testing import reporting_applies

ASSESSED = "reporting.assessed"
DRAFTED = "reporting.draft_created"
SUBMITTED = "reporting.submitted"
NOT_REQUIRED = "notRequired"
DECIDED_AT = "decidedAt"
CLOCK_SKEW = timedelta(minutes=5)
"""A submission may be recorded at most this far in the future (clock differences)."""
STATUS_TEXT = {
    AssessmentStatus.APPLIES: "reportable",
    AssessmentStatus.NOT_APPLICABLE: "not reportable",
    AssessmentStatus.PENDING: "pending",
}

type Key = tuple[str, str]


def regime_not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Reporting regime not found")


def invalid(field_name: str, message: str) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, message, {"field": field_name})


def conflict(reason: str, message: str) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason})


def regime_for(catalog: Catalog, regime_id: str, ticket: LoadedTicket) -> RegimeDocument:
    """The regime, if it exists and applies to tickets of this type, else 404."""
    doc = catalog.regime(regime_id)
    if doc is None or ticket.model.type not in doc.ticket_types:
        raise regime_not_found()
    return doc


async def ticket_tags(session: AsyncSession, ticket_ids: Sequence[str]) -> dict[str, set[str]]:
    """Tag IDs per ticket (the caller may read the tickets, so it may read their tags)."""
    found: dict[str, set[str]] = {t: set() for t in ticket_ids}
    if not ticket_ids:
        return found
    rows = await session.execute(
        select(TicketTag.ticket_id, TicketTag.tag_id).where(
            TicketTag.ticket_id.in_(list(ticket_ids))
        )
    )
    for ticket_id, tag_id in rows:
        found.setdefault(str(ticket_id), set()).add(str(tag_id))
    return found


async def reportable(session: AsyncSession, ticket: LoadedTicket) -> bool:
    """Whether reporting regimes apply to the ticket at all (never to ``testing`` items)."""
    tags = await ticket_tags(session, [ticket.model.id])
    return reporting_applies(tags[ticket.model.id])


def regimes_in_flight(
    catalog: Catalog, started: Catalog | None, ticket_type: str
) -> list[RegimeDocument]:
    """The regimes of a work item's obligations: the current version's for its type, then
    those only the version its obligations started under has (FT-090, FT-R7). A regime a
    later version dropped, or no longer applies to the type, keeps its running clock, as
    :func:`vibesoar_compliance.config.in_flight.in_flight_deadlines` keeps a dropped rule;
    obligations that start after the promotion no longer get it."""
    docs = catalog.regimes_for(ticket_type)
    if started is not None:
        have = {d.id for d in docs}
        docs += [d for d in started.regimes_for(ticket_type) if d.id not in have]
    return docs


async def regime_for_reporting(
    session: AsyncSession, catalog: Catalog, regime_id: str, ticket: LoadedTicket
) -> RegimeDocument:
    """:func:`regime_for`, and 404 for a ``testing`` item: no regime applies to it. A
    regime only the version the obligation started under has is still reported to
    (:func:`regimes_in_flight`)."""
    try:
        doc = regime_for(catalog, regime_id, ticket)
    except ApiError:
        started = (await started_catalogs(session, [ticket])).get(ticket.model.id)
        if started is None:
            raise
        doc = regime_for(started, regime_id, ticket)
    if not await reportable(session, ticket):
        raise regime_not_found()
    return doc


@dataclass
class Stored:
    rows: dict[Key, ObligationRow] = field(default_factory=dict)
    submissions: dict[Key, list[SubmissionRow]] = field(default_factory=dict)


async def load_stored(
    session: AsyncSession, ticket_ids: Sequence[str], *, for_update: bool = False
) -> Stored:
    stored = Stored()
    if not ticket_ids:
        return stored
    stmt = select(ObligationRow).where(ObligationRow.ticket_id.in_(ticket_ids))
    if for_update:
        stmt = stmt.with_for_update()
    for row in await session.scalars(stmt.execution_options(populate_existing=True)):
        stored.rows[(row.ticket_id, row.regime_id)] = row
    submissions = await session.scalars(
        select(SubmissionRow)
        .where(SubmissionRow.ticket_id.in_(ticket_ids))
        .order_by(SubmissionRow.submitted_at, SubmissionRow.id)
    )
    for sub in submissions:
        stored.submissions.setdefault((sub.ticket_id, sub.regime_id), []).append(sub)
    return stored


def recorded_assessment(row: ObligationRow | None) -> Assessment | None:
    """The stored decision, or ``None`` when there is none (or it is unreadable)."""
    if row is None or not row.assessment:
        return None
    try:
        return Assessment.model_validate(row.assessment)
    except ValidationError:
        return None


def _submission(row: SubmissionRow) -> Submission:
    return Submission(
        id=str(row.id),
        rule_id=row.rule_id,
        submitted_at=row.submitted_at,
        submitted_by=row.submitted_by,
        authority_reference=row.authority_reference,
        delay_reason=row.delay_reason,
    )


def obligation(
    doc: RegimeDocument,
    ticket: LoadedTicket,
    assessment: Assessment,
    row: ObligationRow | None,
    submissions: Sequence[SubmissionRow],
    started: Catalog | None = None,
    notice: NoticeState | None = None,
) -> ReportingObligation:
    """``started``: the catalog of the version the obligation started under (FT-050); each
    deadline is then the earlier of its due time there and in ``doc``. ``notice``: the
    breach's notices and dispensation (AN-059, :func:`with_notice`)."""
    anchors = Anchors(
        discovered_at=ticket.row.discovered_at or ticket.model.created_at,
        classified_at=row.classified_at if row is not None else None,
        submissions=[SubmissionTime(s.rule_id, s.submitted_at) for s in submissions],
    )
    if assessment.status is AssessmentStatus.NOT_APPLICABLE:
        deadlines: list[ComputedDeadline] = []
    else:
        deadlines = in_flight_deadlines(
            None if started is None else started.regime(doc.id), doc, anchors
        )
    if assessment.status is AssessmentStatus.APPLIES and notice is not None:
        deadlines = with_notice(doc, started, deadlines, notice)
    return ReportingObligation(
        ticket_id=ticket.model.id,
        regime_id=doc.id,
        assessment=assessment,
        deadlines=deadlines,
        submissions=[_submission(s) for s in submissions],
    )


def with_notice(
    doc: RegimeDocument,
    started: Catalog | None,
    deadlines: Sequence[ComputedDeadline],
    notice: NoticeState,
) -> list[ComputedDeadline]:
    """The data-subject clocks of an applying regime as the breach's closure counts them
    (AN-059): a clock :func:`met_by_notice` and not met by a submission is met at the first
    notice recorded as sent, else not required while the dispensation is in force. Every
    other clock is as computed; no due time ever changes."""
    marked: list[ComputedDeadline] = []
    for deadline in deadlines:
        if deadline.met_at is not None or not met_by_notice(doc, started, deadline.rule_id):
            marked.append(deadline)
        elif notice.sent_at is not None:
            marked.append(deadline.model_copy(update={"met_at": notice.sent_at}))
        elif notice.dispensation is not None:
            marked.append(deadline.model_copy(update={"not_required": notice.dispensation}))
        else:
            marked.append(deadline)
    return marked


async def notice_states(
    session: AsyncSession, tickets: Sequence[LoadedTicket]
) -> dict[str, NoticeState]:
    """The breach records' :class:`~vibesoar_api.compliance.privacy.NoticeState` of the
    ``data_breach`` tickets among ``tickets`` (none asked for any other ticket)."""
    breaches = [t for t in tickets if t.model.type.value == PRIVACY_TYPE]
    if not breaches:
        return {}
    return await breach_records().notice_states(session, breaches)


def _sign_off_time_withheld(
    principal: Principal, ticket: LoadedTicket, dispensation: DeadlineDispensation | None
) -> bool:
    """The dispensation's sign-off time is withheld from ``principal`` (AN-110)."""
    return dispensation is not None and breach_records().withholds_dispensation_time(
        principal, ticket, dispensation
    )


def _without_sign_off_time(deadline: dict[str, JsonValue]) -> dict[str, JsonValue]:
    dispensation = deadline.get(NOT_REQUIRED)
    if not isinstance(dispensation, dict):
        return deadline
    return {**deadline, NOT_REQUIRED: mask_fields(dispensation, [DECIDED_AT], reveal=False)}


def _sign_off_time_masked(
    item: ReportingObligation, principal: Principal, ticket: LoadedTicket
) -> ReportingObligation:
    """Without the dispensation's sign-off time where it is withheld (AN-110). The time is
    replaced before the answer is validated again, so no error can carry it."""
    dispensations = [d.not_required for d in item.deadlines if d.not_required is not None]
    if not any(_sign_off_time_withheld(principal, ticket, d) for d in dispensations):
        return item
    payload: dict[str, JsonValue] = item.model_dump(mode="json", by_alias=True)
    deadlines = payload.get("deadlines")
    if isinstance(deadlines, list):
        payload["deadlines"] = [
            _without_sign_off_time(d) if isinstance(d, dict) else d for d in deadlines
        ]
    payload["maskedFields"] = [
        *(str(name) for name in item.masked_fields),
        str(ObligationMaskedField.DEADLINES_NOT_REQUIRED_DECIDED_AT),
    ]
    return ReportingObligation.model_validate(payload)


def _masked(
    item: ReportingObligation, principal: Principal, ticket: LoadedTicket
) -> ReportingObligation:
    """What the reader has no need to know (NFR-07): the free text of a ``cid`` ticket
    (:func:`_free_text_masked`), and a dispensation's sign-off time where the breach masks
    its dates (:func:`_sign_off_time_masked`, AN-110)."""
    return _sign_off_time_masked(_free_text_masked(item, principal, ticket), principal, ticket)


def _free_text_masked(
    item: ReportingObligation, principal: Principal, ticket: LoadedTicket
) -> ReportingObligation:
    """The rationale and the reasons for a delay are free text: on a ``cid`` ticket they
    need need-to-know (NFR-07)."""
    reasons = any(s.delay_reason for s in item.submissions)
    if ticket.model.classification is not Classification.CID or not (
        item.assessment.rationale or reasons
    ):
        return item
    if may_reveal_cid(principal, ticket.resource):
        return item
    masked_fields: list[ObligationMaskedField] = []
    update: dict[str, object] = {
        "submissions": [
            s if s.delay_reason is None else s.model_copy(update={"delay_reason": CID_MASK})
            for s in item.submissions
        ]
    }
    if item.assessment.rationale:
        update["assessment"] = item.assessment.model_copy(update={"rationale": CID_MASK})
        masked_fields.append(ObligationMaskedField.ASSESSMENT_RATIONALE)
    if reasons:
        masked_fields.append(ObligationMaskedField.SUBMISSIONS_DELAY_REASON)
    update["masked_fields"] = masked_fields
    return item.model_copy(update=update)


async def obligations(
    session: AsyncSession,
    principal: Principal,
    ticket: LoadedTicket,
    catalog: Catalog,
    visible: ColumnElement[bool],
) -> list[ReportingObligation]:
    """One obligation per regime for the ticket's type; pending ones carry a suggestion.
    None for a ``testing`` item."""
    if not await reportable(session, ticket):
        return []
    stored = await load_stored(session, [ticket.model.id])
    started = (await started_catalogs(session, [ticket])).get(ticket.model.id)
    notice = (await notice_states(session, [ticket])).get(ticket.model.id)
    docs = regimes_in_flight(catalog, started, ticket.model.type.value)
    facts: TicketFacts | None = None
    result: list[ReportingObligation] = []
    for doc in docs:
        key = (ticket.model.id, doc.id)
        row = stored.rows.get(key)
        assessment = recorded_assessment(row)
        if assessment is None:
            if facts is None:
                facts = await ticket_facts(session, ticket, visible)
            assessment = pending(doc, facts)
        item = obligation(
            doc, ticket, assessment, row, stored.submissions.get(key, []), started, notice
        )
        result.append(_masked(item, principal, ticket))
    return result


async def one_obligation(
    session: AsyncSession,
    principal: Principal,
    ticket: LoadedTicket,
    doc: RegimeDocument,
    visible: ColumnElement[bool],
) -> ReportingObligation:
    stored = await load_stored(session, [ticket.model.id])
    key = (ticket.model.id, doc.id)
    row = stored.rows.get(key)
    assessment = recorded_assessment(row)
    if assessment is None:
        assessment = pending(doc, await ticket_facts(session, ticket, visible))
    started = (await started_catalogs(session, [ticket])).get(ticket.model.id)
    notice = (await notice_states(session, [ticket])).get(ticket.model.id)
    item = obligation(
        doc, ticket, assessment, row, stored.submissions.get(key, []), started, notice
    )
    return _masked(item, principal, ticket)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _same(a: Assessment, b: Assessment) -> bool:
    return (a.status, a.criteria_met, a.rationale) == (b.status, b.criteria_met, b.rationale)


async def decide_assessment(
    session: AsyncSession,
    principal: Principal,
    ticket: LoadedTicket,
    doc: RegimeDocument,
    body: AssessmentDecision,
    now: datetime,
    visible: ColumnElement[bool],
) -> None:
    """Record the person's decision. An identical decision changes nothing and emits nothing.

    The first decision that the regime applies is the ``classified`` anchor, and it stays:
    deciding "not applicable" and "applies" again never restarts a clock that runs from
    the classification (AN-090, DORA's initial report)."""
    stored = await load_stored(session, [ticket.model.id], for_update=True)
    key = (ticket.model.id, doc.id)
    row = stored.rows.get(key)
    suggestion = suggest(doc, await ticket_facts(session, ticket, visible))
    try:
        assessment = decide(doc, body, suggestion, decided_by=principal.user_id, decided_at=now)
    except DecisionError as error:
        raise invalid(error.field, str(error)) from None
    current = recorded_assessment(row)
    if current is not None and _same(current, assessment):
        return
    if not body.applies and stored.submissions.get(key):
        raise conflict(
            "submissions_recorded",
            "Submissions are recorded for this regime; it cannot become not applicable",
        )
    payload_assessment: dict[str, JsonValue] = assessment.model_dump(mode="json", by_alias=True)
    if row is None:
        row = ObligationRow(ticket_id=ticket.model.id, regime_id=doc.id)
        session.add(row)
    row.assessment = dict(payload_assessment)
    if body.applies:
        row.classified_at = row.classified_at or now
    await session.flush()
    emit_ticket_event(
        session,
        ASSESSED,
        ticket.model.id,
        principal.user_id,
        {
            "verb": "assessed",
            "object": f"{doc.regime.name} as {STATUS_TEXT[assessment.status]}"[:500],
            "regimeId": doc.id,
            "status": assessment.status.value,
            "criteriaMet": list(assessment.criteria_met),
            "suggestedApplies": suggestion.applies,
            "rationaleSha256": _sha256(assessment.rationale),
        },
    )


async def draft_report(
    session: AsyncSession,
    principal: Principal,
    ticket: LoadedTicket,
    doc: RegimeDocument,
    rule_id: str,
    visible: ColumnElement[bool],
) -> ReportDraft:
    if rule_id not in doc.rule_ids():
        raise invalid("ruleId", f"Regime {doc.id} has no deadline rule {rule_id}")
    stored = await load_stored(session, [ticket.model.id])
    key = (ticket.model.id, doc.id)
    row = stored.rows.get(key)
    facts = await ticket_facts(session, ticket, visible)
    assessment = recorded_assessment(row) or pending(doc, facts)
    started = (await started_catalogs(session, [ticket])).get(ticket.model.id)
    item = obligation(doc, ticket, assessment, row, stored.submissions.get(key, []), started)
    deadline = next((d for d in item.deadlines if d.rule_id == rule_id), None)
    draft = build_draft(
        doc,
        rule_id,
        facts,
        assessment,
        deadline,
        classified_at=row.classified_at if row is not None else None,
    )
    rule = next(r for r in doc.regime.deadlines if r.id == rule_id)
    emit_ticket_event(
        session,
        DRAFTED,
        ticket.model.id,
        principal.user_id,
        {
            "verb": "drafted",
            "object": f"the {rule.name} for {doc.regime.authority}"[:500],
            "regimeId": doc.id,
            "ruleId": rule_id,
            "cidRemoved": draft.cid_removed,
            "textSha256": _sha256(draft.text_md),
        },
    )
    return draft


def _previous_rules(doc: RegimeDocument, rule_id: str) -> set[str]:
    rule = next(r for r in doc.regime.deadlines if r.id == rule_id)
    return {
        o.submission_ref
        for o in rule.offsets
        if o.anchor is DeadlineAnchor.PREVIOUS_SUBMISSION and o.submission_ref is not None
    }


def met_by_notice(doc: RegimeDocument, started: Catalog | None, rule_id: str) -> bool:
    """A clock of informing the data subjects: the rule is ``satisfiedByNotice`` in the
    regime data (AN-051), in ``doc`` and in the version the obligation started under
    (``started``) wherever that version has the rule. The stricter reading: a version in
    flight that does not mark the rule keeps it a clock only a submission meets."""
    versions = [doc]
    earlier = None if started is None else started.regime(doc.id)
    if earlier is not None:
        versions.append(earlier)
    rules = [r for v in versions for r in v.regime.deadlines if r.id == rule_id]
    return bool(rules) and all(r.satisfied_by_notice for r in rules)


def is_late(deadline: ComputedDeadline | None, submitted_at: datetime) -> bool:
    """Recorded after the due time of a ``statutory`` rule (a legal deadline missed),
    unless an earlier submission of the rule met it in time (a later phase recorded under
    the same rule). A ``target`` is the bank's own and never needs reasons; a rule without
    a due time yet cannot be late."""
    if deadline is None or deadline.kind is not DeadlineKind.STATUTORY or deadline.due_at is None:
        return False
    if deadline.met_at is not None and deadline.met_at <= deadline.due_at:
        return False
    return submitted_at > deadline.due_at


async def _late(
    session: AsyncSession,
    ticket: LoadedTicket,
    doc: RegimeDocument,
    stored: Stored,
    body: SubmissionCreate,
    now: datetime,
) -> tuple[bool, bool]:
    """ADR 0028 PD5 for every regime (AN-051): whether the submission is late
    (:func:`is_late`, on the clocks of the version in flight); a late one states its
    reasons (422 ``delay_reason_required``). Second: whether a ``statutory`` rule's due
    time had passed when the submission was recorded while ``submittedAt`` lies before it
    (AN-090): a time the person states, which the event keeps beside the recording time."""
    key = (ticket.model.id, doc.id)
    started = (await started_catalogs(session, [ticket])).get(ticket.model.id)
    item = obligation(
        doc,
        ticket,
        recorded_assessment(stored.rows.get(key)) or Assessment(status=AssessmentStatus.PENDING),
        stored.rows.get(key),
        stored.submissions.get(key, []),
        started,
    )
    deadline = next((d for d in item.deadlines if d.rule_id == body.rule_id), None)
    late = is_late(deadline, body.submitted_at)
    if late and (body.delay_reason is None or body.delay_reason.strip() == ""):
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "This legal deadline has passed: state the reasons for the delay",
            {"field": "delayReason", "reason": "delay_reason_required"},
        )
    return late, not late and is_late(deadline, now)


async def _privacy_checks(
    session: AsyncSession, ticket: LoadedTicket, doc: RegimeDocument, body: SubmissionCreate
) -> None:
    """ADR 0028 PD3 for a regime of the privacy family: every submission has an approved
    draft (409 ``draft_not_approved``; fails closed until AN-013); for a rule a notice
    meets (:func:`met_by_notice`) an approved notice counts too. What was sent was
    approved first: a submission dated before every approval in force is refused (422
    ``submitted_before_approval``, AN-090; ``CLOCK_SKEW`` for a time given to the
    minute)."""
    started = (await started_catalogs(session, [ticket])).get(ticket.model.id)
    notice_rule = met_by_notice(doc, started, body.rule_id)
    records = breach_records()
    if not await records.has_approved_draft(
        session, ticket, doc.id, body.rule_id, notice_rule=notice_rule
    ):
        raise conflict(
            "draft_not_approved",
            "Record a submission only for a draft approved under four-eyes",
        )
    if not await records.has_approved_draft(
        session,
        ticket,
        doc.id,
        body.rule_id,
        notice_rule=notice_rule,
        approved_by=body.submitted_at + CLOCK_SKEW,
    ):
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "A submission is made only after its draft's approval",
            {"field": "submittedAt", "reason": "submitted_before_approval"},
        )


async def record_submission(
    session: AsyncSession,
    principal: Principal,
    ticket: LoadedTicket,
    doc: RegimeDocument,
    body: SubmissionCreate,
    now: datetime,
) -> None:
    """Record a submission a person made to the authority. KNOTS never submits itself.
    Every clock runs from awareness (CMP2), so nothing was submitted before it (AN-090)."""
    if body.rule_id not in doc.rule_ids():
        raise invalid("ruleId", f"Regime {doc.id} has no deadline rule {body.rule_id}")
    if body.submitted_at > now + CLOCK_SKEW:
        raise invalid("submittedAt", "A submission cannot lie in the future")
    if body.submitted_at < (ticket.row.discovered_at or ticket.model.created_at):
        raise ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "A submission cannot lie before the awareness of the incident",
            {"field": "submittedAt", "reason": "submitted_before_awareness"},
        )
    stored = await load_stored(session, [ticket.model.id], for_update=True)
    key = (ticket.model.id, doc.id)
    assessment = recorded_assessment(stored.rows.get(key))
    if assessment is None or assessment.status is not AssessmentStatus.APPLIES:
        raise conflict(
            "assessment_not_applies",
            "Record the decision that the regime applies before recording a submission",
        )
    earlier = stored.submissions.get(key, [])
    previous = _previous_rules(doc, body.rule_id)
    if previous and not any(s.rule_id in previous for s in earlier):
        raise conflict(
            "previous_submission_missing",
            f"Record the {', '.join(sorted(previous))} submission first",
        )
    reference = body.authority_reference.casefold()
    if any(
        s.rule_id == body.rule_id and s.authority_reference.casefold() == reference for s in earlier
    ):
        raise conflict("duplicate_submission", "This submission is already recorded")
    late, recorded_after_due = await _late(session, ticket, doc, stored, body, now)
    reason = None if body.delay_reason is None else body.delay_reason.strip() or None
    if is_privacy_regime(doc):
        await _privacy_checks(session, ticket, doc, body)
    await ensure_caller(session, principal)
    row = SubmissionRow(
        ticket_id=ticket.model.id,
        regime_id=doc.id,
        rule_id=body.rule_id,
        submitted_at=body.submitted_at,
        submitted_by=principal.user_id,
        authority_reference=body.authority_reference,
        delay_reason=reason,
    )
    session.add(row)
    await session.flush()
    rule = next(r for r in doc.regime.deadlines if r.id == body.rule_id)
    emit_ticket_event(
        session,
        SUBMITTED,
        ticket.model.id,
        principal.user_id,
        {
            "verb": "recorded",
            "object": (
                f"the {rule.name} to {doc.regime.authority} as submitted "
                f"(reference {body.authority_reference})"
            )[:500],
            "regimeId": doc.id,
            "ruleId": body.rule_id,
            "submissionId": str(row.id),
            "submittedAt": body.submitted_at.isoformat(),
            "authorityReference": body.authority_reference,
            **({} if reason is None else {"delayReasonSha256": _sha256(reason)}),
            "late": late,
            **({"recordedAfterDue": True} if recorded_after_due else {}),
        },
    )


async def deadline_overview(
    session: AsyncSession, principal: Principal, catalog: Catalog, now: datetime
) -> list[DeadlineOverviewItem]:
    """Open deadlines of every readable ticket, earliest first.

    Decided obligations that apply always count. Undecided ones count while the ticket is
    open, because their clocks already run from discovery. Not applicable ones never do.
    A data-subject clock met by a notice sent leaves the overview as a met one does; one
    that needs no notice (AN-059) stays in it, marked ``notRequired``, so the dashboard
    shows it as not required, never as overdue, and never hides it.
    """
    types = sorted({t for doc in catalog.regimes.values() for t in doc.ticket_types})
    if not types:
        return []
    tickets, _ = await scan(session, principal, [TicketRow.type.in_(types)], now)
    tags = await ticket_tags(session, [t.model.id for t in tickets])
    tickets = [t for t in tickets if reporting_applies(tags.get(t.model.id, set()))]
    stored = await load_stored(session, [t.model.id for t in tickets])
    started = await started_catalogs(session, tickets)
    notices = await notice_states(session, tickets)
    items: list[DeadlineOverviewItem] = []
    for ticket in tickets:
        begun = started.get(ticket.model.id)
        notice = notices.get(ticket.model.id)
        withheld = _sign_off_time_withheld(
            principal, ticket, None if notice is None else notice.dispensation
        )
        for doc in regimes_in_flight(catalog, begun, ticket.model.type.value):
            key = (ticket.model.id, doc.id)
            row = stored.rows.get(key)
            assessment = recorded_assessment(row) or Assessment(status=AssessmentStatus.PENDING)
            if assessment.status is AssessmentStatus.PENDING and (
                ticket.model.state in CLOSED_STATES
            ):
                continue
            item = obligation(
                doc,
                ticket,
                assessment,
                row,
                stored.submissions.get(key, []),
                started.get(ticket.model.id),
                notice,
            )
            items += [
                _overview_item(item, d, d.due_at, withheld=withheld)
                for d in item.deadlines
                if d.due_at is not None and d.met_at is None
            ]
    items.sort(key=lambda i: (i.due_at, i.ticket_id, i.regime_id, i.rule_id))
    return items


def _overview_item(
    item: ReportingObligation, deadline: ComputedDeadline, due_at: datetime, *, withheld: bool
) -> DeadlineOverviewItem:
    """One open deadline of the overview; a dispensation's sign-off time is withheld and
    named where ``withheld`` (AN-110), replaced before the item is validated."""
    shown = DeadlineOverviewItem(
        ticket_id=item.ticket_id,
        regime_id=item.regime_id,
        rule_id=deadline.rule_id,
        due_at=due_at,
        kind=deadline.kind,
        not_required=deadline.not_required,
    )
    if not withheld or deadline.not_required is None:
        return shown
    payload = _without_sign_off_time(shown.model_dump(mode="json", by_alias=True))
    payload["maskedFields"] = [str(DeadlineOverviewMaskedField.NOT_REQUIRED_DECIDED_AT)]
    return DeadlineOverviewItem.model_validate(payload)
