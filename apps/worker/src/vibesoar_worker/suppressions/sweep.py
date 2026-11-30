"""The suppressions sweep, every minute in one transaction in system scope (ADR 0025 S2, S4).

In this order, each change with exactly one outbox event (one audit record and one system
note on the creating ticket; KNOTS is the actor), rows claimed ``FOR UPDATE SKIP LOCKED`` so
overlapping sweeps never act twice:

1. **Lapse**: a request not decided within ``requestLapseHours`` (72) becomes ``lapsed``
   (``suppression.lapsed``); a renewal that waits that long is dropped
   (``suppression.renewal_lapsed``), the record stays in force until its expiry.
2. **Expiry**: an active or suspended suppression past ``expiresAt`` becomes ``expired``
   (``suppression.expired``, with the signals it hid). Matching stopped at ``expiresAt``
   already (it compares the clock); this records it.
3. **Reminder**: three days before its expiry, once per expiry date
   (``reminded_expires_at``): ``suppression.expiry_reminder`` and ``suppression_expiry``
   for the creator.
4. **Guardrails changed** (S1): an active suppression the guardrails in force no longer
   allow (a promoted narrowing) becomes ``suspended`` (``guardrails_changed``,
   ``suppression.suspended`` with the reason codes). Nothing is ever widened.
5. **Daily digest** (S4): for every UTC day that ended, each suppression with matches that
   day gets one ``suppression_match_days`` row (counts per outcome, first and last match,
   SHA-256 of the day's sorted match ids) and one ``suppression.matches_noted`` event, so
   every match is chained into the audit trail without an audit record per match.
6. **Volume** (S4 trigger 3): more than ``volumeReviewPerDay`` matches today suspends the
   suppression for review, once per day.
7. **True positives** (S4 trigger 1) the detection paths did not see: ``high`` and
   ``critical`` signals received, and incidents of priority ``high`` or ``critical`` created
   or changed, in the last ten minutes (``review.review_on_true_positive``; one review per
   incident or signal and suppression, so the overlap of runs is harmless).
"""

import hashlib
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from typing import Final

from sqlalchemy import Date, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Priority, Role, TicketType
from vibesoar_contracts.signals import SignalSeverity
from vibesoar_contracts.suppressions import (
    SuppressionMatchOutcome,
    SuppressionNotificationKind,
    SuppressionReviewReason,
    SuppressionReviewTrigger,
    SuppressionState,
)
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_contracts.workflows import is_closed_state
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy.config.detection.compiled import SuppressionGuardrails
from vibesoar_policy.suppressions import outside_guardrails, volume_review_due
from vibesoar_worker.detection.suppressions import scope_of
from vibesoar_worker.suppressions import events
from vibesoar_worker.suppressions.review import review_on_true_positive, suspend_for_review

REMINDER_BEFORE: Final = timedelta(days=3)
DEFAULT_LAPSE_HOURS: Final = 72
DIGEST_CATCH_UP_DAYS: Final = 7
"""Days a sweep that did not run (an outage) catches up on, oldest first."""
TRUE_POSITIVE_WINDOW: Final = timedelta(minutes=10)
SEVERE_SIGNALS: Final = (SignalSeverity.HIGH, SignalSeverity.CRITICAL)
SEVERE_PRIORITIES: Final = (Priority.HIGH, Priority.CRITICAL)
IN_FORCE: Final = (SuppressionState.ACTIVE, SuppressionState.SUSPENDED)


@dataclass
class SweepReport:
    lapsed: list[str] = field(default_factory=list)
    renewals_lapsed: list[str] = field(default_factory=list)
    expired: list[str] = field(default_factory=list)
    reminded: list[str] = field(default_factory=list)
    suspended: list[str] = field(default_factory=list)
    noted: list[tuple[str, date]] = field(default_factory=list)
    reviewed: list[str] = field(default_factory=list)


def _date(moment: datetime) -> str:
    return moment.astimezone(UTC).date().isoformat()


def digest(match_ids: Sequence[int]) -> str:
    """SHA-256 of the day's match ids, sorted, one per line (the audit chain's link)."""
    text_ids = "\n".join(str(i) for i in sorted(match_ids))
    return hashlib.sha256(text_ids.encode()).hexdigest()


async def _hidden(session: AsyncSession, suppression_id: str) -> int:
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


async def lapse(
    session: AsyncSession,
    now: datetime,
    guardrails: SuppressionGuardrails | None,
    report: SweepReport,
    limit: int,
) -> None:
    hours = guardrails.request_lapse_hours if guardrails is not None else DEFAULT_LAPSE_HOURS
    cutoff = now - timedelta(hours=hours)
    requests = await session.scalars(
        select(db.Suppression)
        .where(
            db.Suppression.state == SuppressionState.REQUESTED,
            db.Suppression.created_at <= cutoff,
        )
        .order_by(db.Suppression.created_at)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    for row in list(requests):
        row.state = SuppressionState.LAPSED
        await session.flush()
        events.write(
            session,
            "suppression.lapsed",
            row,
            verb="lapsed suppression",
            obj=f"{row.id}: not decided within {hours} hours",
            payload={"lapseHours": hours},
        )
        report.lapsed.append(row.id)
    renewals = await session.execute(
        select(db.Suppression, db.SuppressionRevision.requested_at)
        .join(
            db.SuppressionRevision,
            (db.SuppressionRevision.suppression_id == db.Suppression.id)
            & (db.SuppressionRevision.revision == db.Suppression.pending_revision),
        )
        .where(
            db.Suppression.pending_revision.is_not(None),
            db.SuppressionRevision.requested_at <= cutoff,
        )
        .limit(limit)
        .with_for_update(of=db.Suppression, skip_locked=True)
    )
    for row, _ in list(renewals):
        pending = row.pending_revision
        row.pending_revision = None
        await session.flush()
        events.write(
            session,
            "suppression.renewal_lapsed",
            row,
            verb="dropped the renewal of suppression",
            obj=f"{row.id}: not decided within {hours} hours",
            payload={"lapseHours": hours, "pendingRevision": pending},
        )
        report.renewals_lapsed.append(row.id)


async def expire(session: AsyncSession, now: datetime, report: SweepReport, limit: int) -> None:
    rows = await session.scalars(
        select(db.Suppression)
        .where(db.Suppression.state.in_(IN_FORCE), db.Suppression.expires_at <= now)
        .order_by(db.Suppression.expires_at, db.Suppression.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    for row in list(rows):
        hidden = await _hidden(session, row.id)
        before = row.state
        row.state = SuppressionState.EXPIRED
        row.review_reason = None
        row.pending_revision = None
        await session.flush()
        events.write(
            session,
            "suppression.expired",
            row,
            verb="expired suppression",
            obj=f"{row.id}; {hidden} signals suppressed",
            payload={
                "stateBefore": before.value,
                "expiresAt": row.expires_at.isoformat(),
                "suppressedCount": hidden,
            },
        )
        report.expired.append(row.id)


async def remind(session: AsyncSession, now: datetime, report: SweepReport, limit: int) -> None:
    rows = await session.scalars(
        select(db.Suppression)
        .where(
            db.Suppression.state.in_(IN_FORCE),
            db.Suppression.expires_at > now,
            db.Suppression.expires_at <= now + REMINDER_BEFORE,
            db.Suppression.reminded_expires_at.is_distinct_from(db.Suppression.expires_at),
        )
        .order_by(db.Suppression.expires_at, db.Suppression.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    for row in list(rows):
        row.reminded_expires_at = row.expires_at
        await session.flush()
        events.write(
            session,
            "suppression.expiry_reminder",
            row,
            verb="sent the expiry reminder: suppression",
            obj=f"{row.id} expires on {_date(row.expires_at)}",
            payload={"expiresAt": row.expires_at.isoformat(), "creatorId": row.created_by},
        )
        events.notify(session, SuppressionNotificationKind.EXPIRY, {row.created_by}, row.ticket_id)
        report.reminded.append(row.id)


async def _requester_roles(session: AsyncSession, row: db.Suppression) -> frozenset[Role]:
    found = await session.scalar(
        select(db.SuppressionRevision.requester_roles).where(
            db.SuppressionRevision.suppression_id == row.id,
            db.SuppressionRevision.revision == row.revision,
        )
    )
    known = {r.value for r in Role}
    return frozenset(Role(v) for v in (found or []) if v in known)


async def guardrails_changed(
    session: AsyncSession,
    now: datetime,
    guardrails: SuppressionGuardrails | None,
    report: SweepReport,
    limit: int,
) -> None:
    """A narrowing in force suspends what no longer fits (S1). Without a loaded version
    nothing matches anyway (fail visible), and nothing is suspended for it."""
    if guardrails is None:
        return
    rows = await session.scalars(
        select(db.Suppression)
        .where(db.Suppression.state == SuppressionState.ACTIVE)
        .order_by(db.Suppression.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    for row in list(rows):
        start = row.starts_at or row.created_at
        found = outside_guardrails(
            scope_of(row),
            row.outcome,
            await _requester_roles(session, row),
            start,
            row.expires_at,
            guardrails,
        )
        if not found:
            continue
        row.state = SuppressionState.SUSPENDED
        row.review_reason = SuppressionReviewReason.GUARDRAILS_CHANGED
        await session.flush()
        events.write(
            session,
            "suppression.suspended",
            row,
            verb="suspended suppression",
            obj=f"{row.id}: outside the guardrails in force",
            payload={
                "reviewReason": SuppressionReviewReason.GUARDRAILS_CHANGED.value,
                "reasons": [r.value for r in found],
            },
        )
        report.suspended.append(row.id)


async def note_days(session: AsyncSession, now: datetime, report: SweepReport) -> None:
    """One digest per suppression and ended UTC day with matches (S4)."""
    today = now.astimezone(UTC).date()
    start = datetime.combine(today - timedelta(days=DIGEST_CATCH_UP_DAYS), time(), UTC)
    end = datetime.combine(today, time(), UTC)
    day_of = cast(func.timezone("UTC", db.SuppressionMatch.matched_at), Date)
    noted = select(db.SuppressionMatchDay.suppression_id, db.SuppressionMatchDay.day).subquery()
    rows = await session.execute(
        select(
            db.SuppressionMatch.suppression_id,
            day_of.label("day"),
            db.SuppressionMatch.id,
            db.SuppressionMatch.outcome,
            db.SuppressionMatch.matched_at,
        )
        .outerjoin(
            noted,
            (noted.c.suppression_id == db.SuppressionMatch.suppression_id)
            & (noted.c.day == day_of),
        )
        .where(
            db.SuppressionMatch.matched_at >= start,
            db.SuppressionMatch.matched_at < end,
            noted.c.suppression_id.is_(None),
        )
        .order_by(db.SuppressionMatch.suppression_id, day_of, db.SuppressionMatch.id)
    )
    grouped: dict[tuple[str, date], list[tuple[int, SuppressionMatchOutcome, datetime]]] = (
        defaultdict(list)
    )
    for sid, day, match_id, outcome, matched_at in rows:
        grouped[(str(sid), day)].append(
            (int(match_id), SuppressionMatchOutcome(outcome), matched_at)
        )
    for (sid, day), found in sorted(grouped.items()):
        row = await session.get(db.Suppression, sid)
        if row is None:
            continue
        counts = {o: sum(1 for _, x, _ in found if x is o) for o in SuppressionMatchOutcome}
        first = min(m for _, _, m in found)
        last = max(m for _, _, m in found)
        sha = digest([i for i, _, _ in found])
        session.add(
            db.SuppressionMatchDay(
                suppression_id=sid,
                day=day,
                suppressed=counts[SuppressionMatchOutcome.SUPPRESSED],
                downgraded=counts[SuppressionMatchOutcome.DOWNGRADED],
                joined_open_case=counts[SuppressionMatchOutcome.JOINED_OPEN_CASE],
                canary_not_suppressed=counts[SuppressionMatchOutcome.CANARY_NOT_SUPPRESSED],
                first_match_at=first,
                last_match_at=last,
                digest_sha256=sha,
                noted_at=now,
            )
        )
        await session.flush()
        hidden = counts[SuppressionMatchOutcome.SUPPRESSED]
        events.write(
            session,
            "suppression.matches_noted",
            row,
            verb="noted for suppression",
            obj=(
                f"{row.id}: {hidden} signals suppressed, "
                f"{counts[SuppressionMatchOutcome.DOWNGRADED]} lowered, "
                f"{counts[SuppressionMatchOutcome.JOINED_OPEN_CASE]} joined an open case "
                f"on {day.isoformat()}"
            ),
            payload={
                "day": day.isoformat(),
                "suppressed": hidden,
                "downgraded": counts[SuppressionMatchOutcome.DOWNGRADED],
                "joinedOpenCase": counts[SuppressionMatchOutcome.JOINED_OPEN_CASE],
                "canaryNotSuppressed": counts[SuppressionMatchOutcome.CANARY_NOT_SUPPRESSED],
                "firstMatchAt": first.isoformat(),
                "lastMatchAt": last.isoformat(),
                "matchIdsSha256": sha,
            },
        )
        report.noted.append((sid, day))


async def volume(
    session: AsyncSession,
    now: datetime,
    guardrails: SuppressionGuardrails | None,
    report: SweepReport,
) -> None:
    if guardrails is None:
        return
    today = now.astimezone(UTC).date()
    start = datetime.combine(today, time(), UTC)
    rows = await session.execute(
        select(db.SuppressionMatch.suppression_id, func.count())
        .join(db.Suppression, db.Suppression.id == db.SuppressionMatch.suppression_id)
        .where(
            db.Suppression.state == SuppressionState.ACTIVE,
            db.SuppressionMatch.matched_at >= start,
        )
        .group_by(db.SuppressionMatch.suppression_id)
    )
    due = sorted(str(s) for s, n in rows if volume_review_due(int(n), guardrails))
    for sid in due:
        row = await session.get(db.Suppression, sid, with_for_update=True, populate_existing=True)
        if row is not None and await suspend_for_review(
            session, row, SuppressionReviewTrigger.VOLUME, f"volume:{today.isoformat()}", now
        ):
            report.reviewed.append(sid)


async def true_positives(session: AsyncSession, now: datetime, report: SweepReport) -> None:
    since = now - TRUE_POSITIVE_WINDOW
    signals = await session.execute(
        select(db.Signal.id, db.Signal.ticket_id, db.Signal.entity_refs)
        .where(
            db.Signal.severity.in_(SEVERE_SIGNALS),
            db.Signal.received_at >= since,
            db.Signal.received_at <= now,
            db.Signal.testing.is_(False),
        )
        .order_by(db.Signal.received_at)
    )
    for signal_id, ticket_id, refs in list(signals):
        ref = f"ticket:{ticket_id}" if ticket_id is not None else f"signal:{signal_id}"
        report.reviewed += await review_on_true_positive(
            session,
            entity_refs=[str(r) for r in refs],
            trigger_ref=ref,
            ticket_id=None if ticket_id is None else str(ticket_id),
            now=now,
        )
    testing = select(db.TicketTag.ticket_id).where(db.TicketTag.tag_id == TESTING_TAG)
    incidents = await session.execute(
        select(db.Ticket.id, db.Ticket.type, db.Ticket.state).where(
            db.Ticket.type == TicketType.INCIDENT,
            db.Ticket.priority.in_(SEVERE_PRIORITIES),
            func.coalesce(db.Ticket.updated_at, db.Ticket.created_at) >= since,
            db.Ticket.id.not_in(testing),
        )
    )
    for ticket_id, ticket_type, state in list(incidents):
        if is_closed_state(ticket_type, state):
            continue
        linked = await session.scalars(
            select(db.Signal.entity_refs).where(db.Signal.ticket_id == ticket_id)
        )
        named = sorted({str(e) for refs in linked for e in refs})
        report.reviewed += await review_on_true_positive(
            session,
            entity_refs=named,
            trigger_ref=f"ticket:{ticket_id}",
            ticket_id=str(ticket_id),
            now=now,
        )


async def sweep(
    session: AsyncSession,
    now: datetime,
    guardrails: SuppressionGuardrails | None,
    *,
    limit: int = 200,
) -> SweepReport:
    """Every step above in the session's transaction (system scope)."""
    await apply_system_scope(session)
    report = SweepReport()
    await lapse(session, now, guardrails, report, limit)
    await expire(session, now, report, limit)
    await remind(session, now, report, limit)
    await guardrails_changed(session, now, guardrails, report, limit)
    await note_days(session, now, report)
    await volume(session, now, guardrails, report)
    await true_positives(session, now, report)
    await session.flush()
    return report
