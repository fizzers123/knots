"""The breach workflow's conditions (ADR 0028 PD1, PD4), checked on ``transitionTicket``
through the guard the ticketing core asks for every ``data_breach`` transition
(``vibesoar_api.tickets.mutations.register_transition_guard``; without it every such
transition is refused).

- ``new`` to ``assessing``: an assignee (409 ``assignee_required``);
- to ``signed_off``: never here, only the DPO's sign-off moves it (``sign_off_required``);
- ``signed_off`` to ``assessing``: always; the sign-off lapses and stays in history;
- ``signed_off`` to ``notifying``: a regime decided as applying (``no_obligation_applies``);
- to ``closed``: :func:`closure_blockers` (from ``signed_off`` with no regime applying).

**Closing** (:func:`closure_blockers`), in this order, the first failing check refuses:

0. ``discovery_correction_pending``: no correction of awareness waits for its decision
   (AN-060: an approval would move every clock that counts from awareness);
1. ``documentation_incomplete`` with ``missingParts``: the facts, the effects and the
   remedial action (GDPR Art. 33(5), DSV Art. 15(4));
2. ``sign_off_missing``: the current revision signed off by the controller's DPO team;
3. ``obligation_undecided`` with ``regimeIds``: every regime of the breach decided, applies
   or not ("Not applicable is a decision too", PD5); from ``signed_off`` none applies
   (else ``obligation_applies``: close through ``notifying``);
4. ``deadline_open`` with ``deadlines`` (``<regime>:<rule>``): every clock of an applying
   regime met by a recorded submission, a late ``statutory`` one with its reasons
   (``createReportSubmission`` requires them). Two kinds of rule count otherwise:

   - **phases** (every offset from ``previous_submission``, DSV Art. 15(2), GDPR Art. 33(4):
     information "may be provided in phases"): optional, never required to close;
   - **the data-subject clocks** (FADP Art. 24(4), GDPR Art. 34): the rules the regime
     data marks ``satisfiedByNotice`` (AN-051, ``compliance.service.met_by_notice``), met by a
     submission, by a notice recorded as sent, or by a **documented dispensation**:
     ``subjectInformationNeeded`` ``no`` (with the rationale) or ``dispensed`` (with its
     ground), in the signed-off revision. For an obligation that started under an earlier
     ``compliance`` version, every version in flight that has the rule must mark it (the
     stricter of the two, as for a rule's ``kind``): a version without the flag, such as
     demo version 2, needs a submission for that clock;
4b. ``delay_reason_missing`` with ``submissionIds`` (AN-081): no submission of an applying
   regime late without its reasons; a submission sent on time that a correction of
   awareness (or a ``compliance`` version with a shorter rule) made late has the reasons
   given afterwards (``delay_reasons``), for its due time in force;
5. ``notice_open`` with ``noticeIds``: every notice approved and recorded as sent, or
   rejected or lapsed; none pending, none approved and unsent;
6. ``notice_missing``: ``subjectInformationNeeded`` ``yes`` and no notice recorded as sent.

**The closing event** (AN-059, ADR 0028 PD8): a closing that passes these checks is
recorded as ``breach.closed`` in place of ``ticket.transitioned``
(:class:`~vibesoar_api.tickets.mutations.TransitionEvent`), in the transition's own
transaction: one activity entry ("closed the breach") and one audit record, with the
states, the SLA clocks met and the note as ``ticket.transitioned`` has them, plus the
controller, the regimes decided as applying, the count of notices sent and the decision on
informing the persons concerned. Ids, enums and counts only.

**The views** (AN-059) show the data-subject clocks as the closure counts them:
:func:`~vibesoar_api.breaches.obligations.breach_obligations` passes the breach's notices
and dispensation (``store.notice_state``) to ``compliance.service.obligation``.
"""

from collections.abc import Sequence
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.breaches import delay_reasons, events, records
from vibesoar_api.breaches.obligations import breach_obligations, started_catalog
from vibesoar_api.breaches.records import Breach, breach_row, conflict
from vibesoar_api.breaches.service import missing_parts
from vibesoar_api.compliance.catalog import get_catalog
from vibesoar_api.compliance.service import met_by_notice
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.mutations import TransitionEvent
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_compliance import Catalog, RegimeDocument
from vibesoar_contracts.breaches import BreachApprovalStatus, SubjectInformation
from vibesoar_contracts.enums import AssessmentStatus, DeadlineAnchor


def is_phase(doc: RegimeDocument, rule_id: str) -> bool:
    """A follow-up phase: every offset runs from a previous submission."""
    rule = next(r for r in doc.regime.deadlines if r.id == rule_id)
    return all(o.anchor is DeadlineAnchor.PREVIOUS_SUBMISSION for o in rule.offsets)


def _refuse(reason: str, message: str, **details: str | int | Sequence[str]) -> ApiError:
    return conflict(reason, message, **details)


async def closure_blockers(
    session: AsyncSession, breach: Breach, catalog: Catalog
) -> ApiError | None:
    """The first reason the breach cannot close, or ``None``. A correction of awareness
    waiting for its decision comes first (AN-060): it may move every clock."""
    if await records.pending_discovery(session, breach) is not None:
        return _refuse(
            "discovery_correction_pending",
            "A correction of awareness waits for its decision: decide it before closing",
        )
    current = await records.current_revision(session, breach.id)
    parts = missing_parts(None if current is None else current.content)
    if current is None or parts:
        return _refuse(
            "documentation_incomplete",
            "The breach documentation is incomplete",
            missingParts=[p.value for p in parts],
        )
    if await records.signed_off(session, breach) is None:
        return _refuse("sign_off_missing", "The current assessment is not signed off")
    content = current.content
    obligations = await breach_obligations(session, breach.ticket, catalog)
    undecided = [
        doc.id for doc, item in obligations if item.assessment.status is AssessmentStatus.PENDING
    ]
    if undecided:
        return _refuse(
            "obligation_undecided",
            "Decide for every regime whether it applies",
            regimeIds=sorted(undecided),
        )
    applying = [
        (doc, item)
        for doc, item in obligations
        if item.assessment.status is AssessmentStatus.APPLIES
    ]
    if breach.state == "signed_off" and applying:
        return _refuse(
            "obligation_applies",
            "A regime applies: the breach closes after notifying",
            regimeIds=sorted(doc.id for doc, _ in applying),
        )
    notices = await records.notices_of(session, breach.id)
    latest = current.number
    sent = [n for n in notices if n.sent_at is not None]
    dispensed = content.subject_information_needed in {
        SubjectInformation.NO,
        SubjectInformation.DISPENSED,
    }
    started = await started_catalog(session, breach.ticket)
    open_deadlines: list[str] = []
    for doc, item in applying:
        for deadline in item.deadlines:
            if deadline.met_at is not None or is_phase(doc, deadline.rule_id):
                continue
            if (sent or dispensed) and met_by_notice(doc, started, deadline.rule_id):
                continue
            open_deadlines.append(f"{doc.id}:{deadline.rule_id}")
    if open_deadlines:
        return _refuse(
            "deadline_open",
            "A reporting deadline is neither met nor done",
            deadlines=sorted(open_deadlines),
        )
    late = await delay_reasons.late_submissions(session, breach.id, applying)
    missing = sorted(str(s.submission_id) for s in late if s.reason_missing)
    if missing:
        return _refuse(
            "delay_reason_missing",
            "A submission is late after a correction of awareness: give the reasons for its delay",
            submissionIds=missing,
        )
    unfinished: list[str] = []
    for notice in notices:
        status, _ = await records.notice_status(session, notice, latest)
        if status is BreachApprovalStatus.PENDING or (
            status is BreachApprovalStatus.APPROVED and notice.sent_at is None
        ):
            unfinished.append(str(notice.id))
    if unfinished:
        return _refuse(
            "notice_open",
            "Every notice is recorded as sent, or rejected",
            noticeIds=unfinished,
        )
    if content.subject_information_needed is SubjectInformation.YES and not sent:
        return _refuse(
            "notice_missing", "The persons concerned are to be informed: record the notice sent"
        )
    return None


async def closed_event(session: AsyncSession, breach: Breach, catalog: Catalog) -> TransitionEvent:
    """``breach.closed`` for a closing that passed :func:`closure_blockers`."""
    current = await records.current_revision(session, breach.id)
    decision = None if current is None else current.content.subject_information_needed
    applying = sorted(
        doc.id
        for doc, item in await breach_obligations(session, breach.ticket, catalog)
        if item.assessment.status is AssessmentStatus.APPLIES
    )
    sent = [n for n in await records.notices_of(session, breach.id) if n.sent_at is not None]
    return TransitionEvent(
        events.CLOSED,
        {
            "verb": "closed",
            "object": "the breach",
            "controllerId": breach.record.controller_id,
            "revision": None if current is None else current.number,
            "regimeIds": list(applying),
            "noticesSent": len(sent),
            "subjectInformation": None if decision is None else decision.value,
        },
    )


async def check_transition(
    session: AsyncSession,
    principal: Principal,
    ticket: LoadedTicket,
    to_state: str,
    now: datetime,
) -> TransitionEvent | None:
    """The guard of ``transitionTicket`` for ``data_breach`` tickets (raises to refuse);
    a closing is recorded as ``breach.closed`` (AN-059)."""
    del principal, now
    record = await breach_row(session, ticket.model.id)
    if record is None:
        raise conflict("not_a_breach_record", "The breach has no record")
    breach = Breach(ticket, record)
    from_state = ticket.model.state
    if (from_state, to_state) == ("new", "assessing") and ticket.model.assignee_id is None:
        raise conflict("assignee_required", "Assign the breach before assessing it")
    if to_state == "signed_off":
        raise conflict("sign_off_required", "Only the DPO's sign-off moves a breach to signed off")
    if to_state == "notifying":
        catalog = get_catalog()
        obligations = await breach_obligations(session, ticket, catalog)
        if not any(i.assessment.status is AssessmentStatus.APPLIES for _, i in obligations):
            raise conflict(
                "no_obligation_applies", "No regime applies: the breach closes after its sign-off"
            )
    if to_state == "closed":
        catalog = get_catalog()
        blocker = await closure_blockers(session, breach, catalog)
        if blocker is not None:
            raise blocker
        return await closed_event(session, breach, catalog)
    return None
