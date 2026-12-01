"""The breach records the compliance routes ask (``vibesoar_api.compliance.privacy``).

- :meth:`BreachStore.has_approved_draft`: a submission to a regime of the privacy family
  is accepted only for an approved draft of that regime and rule, still in force (not
  lapsed) and matching its hash (ADR 0028 PD3, ``409 draft_not_approved``). For the
  data-subject clocks (the rules the regime data marks ``satisfiedByNotice``, in every
  version in flight: ``notice_rule``, from ``compliance.service.met_by_notice``, AN-051)
  an approved notice counts too: the notice is that rule's text.
- :meth:`BreachStore.breach_facts`: the current revision, for the signals of the privacy
  regimes (``vibesoar_compliance.signals.breach_signals``): the controller's jurisdiction
  and the categories the active ``privacy`` version marks as sensitive.
- :meth:`BreachStore.notice_states` (AN-059): for the data-subject clocks of the compliance
  views, the first notice recorded as sent and the dispensation in force: the current
  revision's ``subjectInformationNeeded`` ``no`` or ``dispensed`` while it is signed off
  (``records.signed_off``), with its ground, the revision and the DPO who signed it. A
  revision that does not match its hash dispenses nothing (the clock runs).
- :meth:`BreachStore.withholds_dispensation_time` (AN-110): whether a dispensation's
  sign-off time is withheld from the reader, by AN-107's rule
  (``times.dispensation_time_withheld``); no statement, the loaded ticket decides.

Installed as the records of the process when the breach module is imported.
"""

from collections.abc import Sequence
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.breaches import records, times
from vibesoar_api.compliance.privacy import NoticeState
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_compliance import BreachFacts
from vibesoar_compliance.privacy import method
from vibesoar_compliance.privacy.active import active_privacy
from vibesoar_contracts.breaches import BreachApprovalStatus, SubjectInformation
from vibesoar_contracts.compliance import DeadlineDispensation
from vibesoar_contracts.enums import TicketType

NO_NOTICE = frozenset({SubjectInformation.NO, SubjectInformation.DISPENSED})
"""The decisions that nobody is informed (FADP Art. 24(4)-(5), GDPR Art. 34(1), (3))."""


class BreachStore:
    async def has_approved_draft(
        self,
        session: AsyncSession,
        ticket: LoadedTicket,
        regime_id: str,
        rule_id: str,
        *,
        notice_rule: bool,
        approved_by: datetime | None = None,
    ) -> bool:
        """Whether a draft or notice of the rule is approved. One that no longer matches
        its hash is never approved."""
        if ticket.model.type is not TicketType.DATA_BREACH:
            return False
        latest = await records.revision_number(session, ticket.model.id)
        for draft in await records.drafts_of(session, ticket.model.id):
            if (draft.regime_id, draft.rule_id) != (regime_id, rule_id):
                continue
            try:
                records.check_draft(draft)
            except ApiError:
                continue
            status, decided = await records.draft_status(session, draft, latest)
            if status is BreachApprovalStatus.APPROVED and _approved_by(decided, approved_by):
                return True
        if not notice_rule:
            return False
        for notice in await records.notices_of(session, ticket.model.id):
            try:
                records.notice_sections(notice)
            except ApiError:
                continue
            status, decided = await records.notice_status(session, notice, latest)
            if status is BreachApprovalStatus.APPROVED and _approved_by(decided, approved_by):
                return True
        return False

    async def breach_facts(self, session: AsyncSession, ticket: LoadedTicket) -> BreachFacts | None:
        """The facts of the current revision. A revision that does not match its hash
        suggests nothing."""
        if ticket.model.type is not TicketType.DATA_BREACH:
            return None
        privacy = active_privacy()
        record = await records.breach_row(session, ticket.model.id)
        if privacy is None or record is None:
            return None
        owner = method.as_contract(privacy, record.controller_id)
        if owner is None:
            return None
        try:
            current = await records.current_revision(session, ticket.model.id)
        except ApiError:
            return None
        sensitive = frozenset(
            c for c, doc in privacy.breach.data_categories.items() if doc.sensitive
        )
        return BreachFacts(
            controller_id=owner.id,
            controller_jurisdiction=owner.jurisdiction,
            assessment=None if current is None else current.content,
            revision=None if current is None else current.number,
            sensitive_categories=sensitive,
        )

    async def notice_states(
        self, session: AsyncSession, tickets: Sequence[LoadedTicket]
    ) -> dict[str, NoticeState]:
        found: dict[str, NoticeState] = {}
        for ticket in tickets:
            if ticket.model.type is not TicketType.DATA_BREACH:
                continue
            record = await records.breach_row(session, ticket.model.id)
            if record is None:
                continue
            found[ticket.model.id] = await notice_state(session, records.Breach(ticket, record))
        return found

    def withholds_dispensation_time(
        self, principal: Principal, ticket: LoadedTicket, dispensation: DeadlineDispensation
    ) -> bool:
        return times.dispensation_time_withheld(principal, ticket, dispensation)


async def notice_state(session: AsyncSession, breach: records.Breach) -> NoticeState:
    """The first notice recorded as sent, and the dispensation in force (or ``None``)."""
    sent = [n.sent_at for n in await records.notices_of(session, breach.id) if n.sent_at]
    return NoticeState(
        sent_at=min(sent) if sent else None, dispensation=await dispensation(session, breach)
    )


async def dispensation(
    session: AsyncSession, breach: records.Breach
) -> DeadlineDispensation | None:
    """The current revision's decision that nobody is informed, while it is signed off.

    A revision that does not match its hash dispenses nothing."""
    try:
        sign_off = await records.signed_off(session, breach)
    except ApiError:
        return None
    if sign_off is None:
        return None
    content = sign_off.revision.content
    decision = content.subject_information_needed
    signer = sign_off.decisions.last_decided
    if (
        decision is None
        or decision not in NO_NOTICE
        or signer is None
        or signer.approver_id is None
        or signer.decided_at is None
    ):
        return None
    return DeadlineDispensation(
        subject_information=decision,
        ground=content.subject_information_ground,
        revision=sign_off.revision.number,
        decided_by=signer.approver_id,
        decided_at=signer.decided_at,
    )


STORE = BreachStore()


def _approved_by(decided: records.Decisions, at: datetime | None) -> bool:
    """The approval was decided at or before ``at`` (any time when ``None``)."""
    if at is None:
        return True
    last = decided.last_decided
    return last is not None and last.decided_at is not None and last.decided_at <= at
