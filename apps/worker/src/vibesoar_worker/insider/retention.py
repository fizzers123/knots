"""The retention of insider cases (ADR 0029 IR6) and the end of reveals (IR5).

**The sweep** (:func:`sweep`), one transaction in system scope:

1. **Wait on an unknown configuration.** With no ``insider`` version loaded in this process
   (``active_insider()`` is ``None``) it deletes nothing and logs one line
   (``insider.retention_waiting``, no case id, no subject): it never deletes on an unknown
   configuration (IR8).
2. **What is due.** Every closed case not deleted yet, with its outcome, its closure and the
   latest release of a hold that covered it, goes through ``floors.retention_plan`` (the
   version's ``noFindingDays``, ``referredHrYears``; ``referred_legal`` only after Legal's
   release). A held case is never due.
3. **AN-024's checks, never around them.** ``vibesoar_layers.retention.may_delete_tickets``
   leaves out every case a hold holds now; ``insider_subject_forget`` and
   ``insider_case_forget_evidence`` refuse a held case in the database too, and the delete
   guards of 0053 refuse a held row.
4. **The deletion** of a due case: the subject link (``insider_subject_forget``), the Bronze
   evidence copies (``insider_case_forget_evidence``), the enrichment sections, and the
   texts (the description, the trigger's reference and summary, the outcome's reference,
   rationale and receiving reference, the reasons of its collection requests and
   extensions, the notes of its classification raises, AN-054). It keeps the stub, the
   trigger kind, the outcome kind, the dates, the approvals and the levels of each raise.
   One ``insider.deleted`` event per case (one audit record with the case id and
   what was deleted, counts only, and one system note).

**The end of reveals** (:func:`end_reveals`): an approved reveal whose time ran out becomes
``expired`` with one ``insider.reveal_expired`` event. The API never needed it to stop
showing the identity: the policy and ``insider_subject_reveal`` compare the time on every
read; this records the end.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final

import structlog
from pydantic import JsonValue
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import TicketType
from vibesoar_contracts.insider import InsiderOutcomeKind
from vibesoar_db.models import (
    ContextSection,
    InsiderCaseRaise,
    InsiderCaseRecord,
    InsiderCollection,
    InsiderExtension,
    InsiderReveal,
    OutboxEvent,
    Ticket,
)
from vibesoar_db.models import LegalHold as HoldRow
from vibesoar_db.models import LegalHoldObject as HoldObjectRow
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.retention import may_delete_tickets
from vibesoar_policy.config.insider.compiled import CompiledInsider
from vibesoar_policy.config.insider.floors import ClosedCase, retention_plan

log = structlog.get_logger("vibesoar.insider")

DELETED: Final = "insider.deleted"
REVEAL_EXPIRED: Final = "insider.reveal_expired"
FORGET_LINK: Final = text("SELECT insider_subject_forget(:case_id)")
FORGET_EVIDENCE: Final = text("SELECT insider_case_forget_evidence(:case_id)")


@dataclass
class RetentionReport:
    waiting: bool = False
    deleted: list[str] = field(default_factory=list)
    held: list[str] = field(default_factory=list)


def _event(
    event_type: str, case_id: str, payload: dict[str, JsonValue], now: datetime
) -> OutboxEvent:
    return OutboxEvent(
        event_type=event_type,
        aggregate_type="ticket",
        aggregate_id=case_id,
        actor_id=None,
        payload={"ticketId": case_id, **payload},
        occurred_at=now,
    )


async def _closed_cases(session: AsyncSession) -> list[ClosedCase]:
    rows = await session.execute(
        select(
            InsiderCaseRecord.ticket_id,
            InsiderCaseRecord.outcome_kind,
            Ticket.closed_at,
            InsiderCaseRecord.outcome_recorded_at,
        )
        .join(Ticket, Ticket.id == InsiderCaseRecord.ticket_id)
        .where(
            Ticket.type == TicketType.INSIDER_CASE,
            Ticket.state == "closed",
            InsiderCaseRecord.deleted_at.is_(None),
            InsiderCaseRecord.outcome_kind.is_not(None),
        )
        .order_by(InsiderCaseRecord.ticket_id)
    )
    found = [(r[0], r[1], r[2] or r[3]) for r in rows]
    ids = [case_id for case_id, _, _ in found]
    released: dict[str, datetime] = {}
    if ids:
        for case_id, at in await session.execute(
            select(HoldObjectRow.object_id, func.max(HoldRow.released_at))
            .join(HoldRow, HoldRow.id == HoldObjectRow.hold_id)
            .where(
                HoldObjectRow.object_kind == "ticket",
                HoldObjectRow.object_id.in_(ids),
                HoldRow.released_at.is_not(None),
            )
            .group_by(HoldObjectRow.object_id)
        ):
            if at is not None:
                released[case_id] = at
    free = set(await may_delete_tickets(session, ids))
    return [
        ClosedCase(
            ticket_id=case_id,
            outcome=InsiderOutcomeKind(outcome),
            closed_at=closed_at,
            held=case_id not in free,
            hold_released_at=released.get(case_id),
        )
        for case_id, outcome, closed_at in found
        if outcome is not None and closed_at is not None
    ]


async def _delete(session: AsyncSession, case_id: str, now: datetime) -> dict[str, JsonValue]:
    """Delete the case's texts. Of the raises of the classification only the
    investigators' notes go (AN-054); the levels, the source, the trigger, who and when
    stay. Never of a held case (the guard of 0062)."""
    linked = bool(await session.scalar(FORGET_LINK, {"case_id": case_id}))
    bronze = int(await session.scalar(FORGET_EVIDENCE, {"case_id": case_id}) or 0)
    sections = len(
        list(
            await session.scalars(
                delete(ContextSection)
                .where(ContextSection.ticket_id == case_id)
                .returning(ContextSection.kind)
            )
        )
    )
    await session.execute(
        update(Ticket).where(Ticket.id == case_id).values(description_md="", updated_at=now)
    )
    await session.execute(
        update(InsiderCaseRecord)
        .where(InsiderCaseRecord.ticket_id == case_id)
        .values(
            trigger_reference=None,
            trigger_summary=None,
            outcome_reference=None,
            outcome_rationale=None,
            receiving_reference=None,
            deleted_at=now,
        )
    )
    for table in (InsiderCollection, InsiderExtension):
        await session.execute(update(table).where(table.case_id == case_id).values(reason=None))
    await session.execute(
        update(InsiderCaseRaise)
        .where(InsiderCaseRaise.case_id == case_id, InsiderCaseRaise.note.is_not(None))
        .values(note=None)
    )
    return {
        "subjectLink": linked,
        "bronzeEvidence": bronze,
        "contextSections": sections,
        "texts": ["description", "trigger", "outcome", "requestReasons", "raiseNotes"],
    }


async def sweep(
    session: AsyncSession, now: datetime, compiled: CompiledInsider | None
) -> RetentionReport:
    """One sweep in the caller's transaction (system scope set here)."""
    if compiled is None:
        log.info("insider.retention_waiting", reason="insider_config_unavailable")
        return RetentionReport(waiting=True)
    await apply_system_scope(session)
    cases = await _closed_cases(session)
    plan = retention_plan(compiled, cases, now)
    report = RetentionReport(held=list(plan.held))
    for case_id in await may_delete_tickets(session, plan.due):
        deleted = await _delete(session, case_id, now)
        session.add(
            _event(
                DELETED,
                case_id,
                {
                    "verb": "deleted the subject link and the evidence copies of this case",
                    **deleted,
                },
                now,
            )
        )
        report.deleted.append(case_id)
    await session.flush()
    if report.deleted or report.held:
        log.info("insider.retention", deleted=len(report.deleted), held=len(report.held))
    return report


async def end_reveals(session: AsyncSession, now: datetime) -> list[str]:
    """Approved reveals whose time ran out become ``expired``; their ids."""
    await apply_system_scope(session)
    rows = list(
        await session.scalars(
            select(InsiderReveal)
            .where(InsiderReveal.status == "approved", InsiderReveal.expires_at <= now)
            .with_for_update(skip_locked=True)
        )
    )
    for reveal in rows:
        reveal.status = "expired"
        session.add(
            _event(
                REVEAL_EXPIRED,
                reveal.case_id,
                {"verb": "ended a reveal of the subject", "revealId": str(reveal.id)},
                now,
            )
        )
    await session.flush()
    if rows:
        log.info("insider.reveals_ended", ended=len(rows))
    return [str(r.id) for r in rows]


def utc_now() -> datetime:
    return datetime.now(UTC)
