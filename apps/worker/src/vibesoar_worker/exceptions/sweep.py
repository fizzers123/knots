"""Reminder and expiry of security exceptions (KN-016).

One sweep, in one transaction in system scope:

1. **Reminder.** An exception in ``approved`` or ``active`` whose ``reminderAt`` (30 days
   before expiry) has passed gets one reminder: a system note on the exception
   (``security_exception.reminder``) and an in-app notification for the risk owner. The
   reminder is sent once per expiry date: if the expiry moves, a new one follows.
2. **Expiry.** An ``approved`` or ``active`` exception whose ``expiresAt`` has passed
   moves to ``expired`` (``ticket.transitioned``, actor KNOTS); an approval that was
   never activated does not outlive its expiry either. Every work item it covered is reopened:
   a vulnerability in ``resolved`` goes back to ``in_progress``, a finding in
   ``risk_accepted`` back to ``remediation`` (the transitions of the contract
   workflows). Items in other states are left as they are; the expiry event names them.

Every change emits exactly one outbox event, so the activity consumer writes one note and
the audit writer one record per change. Rows are claimed with ``FOR UPDATE SKIP LOCKED``,
so overlapping sweeps never expire or remind twice.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime

from pydantic import JsonValue
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import TicketType
from vibesoar_contracts.workflows import can_transition
from vibesoar_db.models import ExceptionDetailsRow, Notification, OutboxEvent, Ticket
from vibesoar_db.rls import apply_system_scope

REMINDER = "security_exception.reminder"
TRANSITIONED = "ticket.transitioned"
NOTIFICATION_KIND = "exception_expiry"
ACTIVE = "active"
EXPIRED = "expired"
REMINDED_STATES = ("approved", ACTIVE)
"""Reminded, and expired once ``expiresAt`` has passed."""

REOPEN: Mapping[tuple[TicketType, str], str] = {
    (TicketType.VULNERABILITY, "resolved"): "in_progress",
    (TicketType.FINDING, "risk_accepted"): "remediation",
}
"""Where a covered work item goes when its exception expires."""


@dataclass
class SweepReport:
    reminded: list[str] = field(default_factory=list)
    expired: list[str] = field(default_factory=list)
    reopened: list[str] = field(default_factory=list)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat()


def _event(
    session: AsyncSession, event_type: str, ticket_id: str, payload: dict[str, JsonValue]
) -> None:
    session.add(
        OutboxEvent(
            event_type=event_type,
            aggregate_type="ticket",
            aggregate_id=ticket_id,
            actor_id=None,
            payload={"ticketId": ticket_id, **payload},
        )
    )


async def _already_reminded(session: AsyncSession, ticket_id: str, reminder_at: str) -> bool:
    count = await session.scalar(
        select(func.count())
        .select_from(OutboxEvent)
        .where(
            OutboxEvent.event_type == REMINDER,
            OutboxEvent.aggregate_type == "ticket",
            OutboxEvent.aggregate_id == ticket_id,
            OutboxEvent.payload["reminderAt"].astext == reminder_at,
        )
    )
    return bool(count)


async def _remind(session: AsyncSession, now: datetime, limit: int, report: SweepReport) -> None:
    rows = await session.execute(
        select(Ticket, ExceptionDetailsRow)
        .join(ExceptionDetailsRow, ExceptionDetailsRow.ticket_id == Ticket.id)
        .where(
            Ticket.type == TicketType.SECURITY_EXCEPTION,
            Ticket.state.in_(REMINDED_STATES),
            ExceptionDetailsRow.reminder_at <= now,
            ExceptionDetailsRow.expires_at > now,
        )
        .order_by(ExceptionDetailsRow.reminder_at, Ticket.id)
        .limit(limit)
        .with_for_update(of=ExceptionDetailsRow, skip_locked=True)
    )
    for ticket, details in rows:
        reminder_at = _iso(details.reminder_at)
        if await _already_reminded(session, ticket.id, reminder_at):
            continue
        expires = details.expires_at.astimezone(UTC).date().isoformat()
        _event(
            session,
            REMINDER,
            ticket.id,
            {
                "verb": "sent the expiry reminder: this exception expires on",
                "object": expires,
                "reminderAt": reminder_at,
                "expiresAt": _iso(details.expires_at),
                "riskOwnerId": details.risk_owner_id,
            },
        )
        session.add(
            Notification(user_id=details.risk_owner_id, kind=NOTIFICATION_KIND, ticket_id=ticket.id)
        )
        report.reminded.append(ticket.id)


async def _reopen(
    session: AsyncSession, exception_id: str, covered_ids: list[str], now: datetime
) -> tuple[list[str], list[str]]:
    """Reopen the covered work items. Returns (reopened, left as they are)."""
    reopened: list[str] = []
    kept: list[str] = []
    for covered_id in covered_ids:
        covered = await session.scalar(
            select(Ticket)
            .where(Ticket.id == covered_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if covered is None:
            continue
        target = REOPEN.get((covered.type, covered.state))
        if target is None or not can_transition(covered.type, covered.state, target):
            kept.append(covered_id)
            continue
        from_state = covered.state
        covered.state = target
        covered.updated_at = now
        _event(
            session,
            TRANSITIONED,
            covered_id,
            {
                "fromState": from_state,
                "toState": target,
                "reason": "exception_expired",
                "exceptionId": exception_id,
            },
        )
        reopened.append(covered_id)
    return reopened, kept


async def _expire(session: AsyncSession, now: datetime, limit: int, report: SweepReport) -> None:
    rows = await session.execute(
        select(Ticket, ExceptionDetailsRow)
        .join(ExceptionDetailsRow, ExceptionDetailsRow.ticket_id == Ticket.id)
        .where(
            Ticket.type == TicketType.SECURITY_EXCEPTION,
            Ticket.state.in_(REMINDED_STATES),
            ExceptionDetailsRow.expires_at <= now,
        )
        .order_by(ExceptionDetailsRow.expires_at, Ticket.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    for ticket, details in rows:
        if not can_transition(ticket.type, ticket.state, EXPIRED):
            continue
        from_state = ticket.state
        ticket.state = EXPIRED
        ticket.updated_at = now
        covered = [str(c) for c in details.covered_ticket_ids]
        reopened, kept = await _reopen(session, ticket.id, covered, now)
        _event(
            session,
            TRANSITIONED,
            ticket.id,
            {
                "fromState": from_state,
                "toState": EXPIRED,
                "reason": "expires_at_reached",
                "expiresAt": _iso(details.expires_at),
                "reopenedTicketIds": list(reopened),
                "unchangedTicketIds": list(kept),
            },
        )
        report.expired.append(ticket.id)
        report.reopened.extend(reopened)


async def sweep(session: AsyncSession, now: datetime, *, limit: int = 100) -> SweepReport:
    """Send due reminders and expire due exceptions in the session's transaction."""
    await apply_system_scope(session)
    report = SweepReport()
    await _remind(session, now, limit, report)
    await _expire(session, now, limit, report)
    await session.flush()
    return report
