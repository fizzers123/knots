"""What a ``detection`` version changes beyond its structural diff (ADR 0025 S1).

The configuration pipeline (``vibesoar_api.config``) adds these lines to the impact report
of a ``detection`` version (``diff_report(..., extra_lines=...)``):

- **the 30-day replay of the standing rules**: every stored signal of the last 30 days (at
  most ``VIBESOAR_SUPPRESSIONS_PREVIEW_MAX_ROWS``, newest first) decided by PROD's and by
  the candidate's standing table. One line per source, kind and severity where they
  differ: ``before`` and ``after`` are the signals each hides there; the line is ``wider``
  when the candidate hides more of them, ``narrower`` when fewer, ``both`` when it hides
  others. Counts only. The stored signals carry no category, so a rule that names
  categories is compared without them (it matches nothing in the replay; the structural
  diff lists the rule itself).
- **the active suppressions the candidate puts outside its guardrails**: one ``narrower``
  line per active or suspended suppression that fits PROD's guardrails and not the
  candidate's (``after``: the reason codes). The worker's sweep suspends them
  (``guardrails_changed``) once the candidate is promoted.

The signals are read in KNOTS' system scope: the report shows counts and ids of
suppressions, never a signal.
"""

from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.suppressions.records import scope_of
from vibesoar_contracts.config import ImpactArea, ImpactDiffLine, ImpactDirection
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import SuppressionState
from vibesoar_db import models as db
from vibesoar_db.rls import system_writes
from vibesoar_policy.config.detection.compiled import CompiledDetection, StandingTable
from vibesoar_policy.suppressions import MatchSignal, outside_guardrails, standing_match

REPLAY_DAYS: Final = 30
IN_FORCE: Final = (SuppressionState.ACTIVE, SuppressionState.SUSPENDED)
Key = tuple[str, SignalKind, SignalSeverity]


def replay_lines(
    signals: Sequence[MatchSignal], before: StandingTable, after: StandingTable
) -> list[ImpactDiffLine]:
    """One line per source, kind and severity whose hidden signals differ (pure)."""
    hidden_before: Counter[Key] = Counter()
    hidden_after: Counter[Key] = Counter()
    newly_suppressed: Counter[Key] = Counter()
    newly_visible: Counter[Key] = Counter()
    for signal in signals:
        key = (signal.source_id, signal.kind, signal.severity)
        prod = standing_match(before, signal) is not None
        candidate = standing_match(after, signal) is not None
        hidden_before[key] += prod
        hidden_after[key] += candidate
        newly_suppressed[key] += candidate and not prod
        newly_visible[key] += prod and not candidate
    lines: list[ImpactDiffLine] = []
    for key in sorted(set(newly_suppressed) | set(newly_visible)):
        more, fewer = newly_suppressed[key], newly_visible[key]
        if not more and not fewer:
            continue
        direction = (
            ImpactDirection.BOTH
            if more and fewer
            else ImpactDirection.WIDER
            if more
            else ImpactDirection.NARROWER
        )
        source, kind, severity = key
        lines.append(
            ImpactDiffLine(
                area=ImpactArea.STANDING_REPLAY,
                path=f"replay.{source}.{kind.value}.{severity.value}",
                before=f"hidden {hidden_before[key]}",
                after=f"hidden {hidden_after[key]}, newly hidden {more}, newly visible {fewer}",
                direction=direction,
            )
        )
    return lines


def outside_lines(
    rows: Sequence[tuple[db.Suppression, frozenset[Role]]],
    before: CompiledDetection,
    after: CompiledDetection,
) -> list[ImpactDiffLine]:
    """Active suppressions that fit PROD's guardrails and not the candidate's (pure)."""
    lines: list[ImpactDiffLine] = []
    for row, roles in rows:
        start = row.starts_at or row.created_at
        scope = scope_of(row)
        already_outside_in_prod = outside_guardrails(
            scope, row.outcome, roles, start, row.expires_at, before.guardrails
        )
        if already_outside_in_prod:
            continue
        found = outside_guardrails(
            scope, row.outcome, roles, start, row.expires_at, after.guardrails
        )
        if found:
            lines.append(
                ImpactDiffLine(
                    area=ImpactArea.ACTIVE_SUPPRESSION,
                    path=f"active.{row.id}",
                    before="inside",
                    after=",".join(r.value for r in found)[:200],
                    direction=ImpactDirection.NARROWER,
                )
            )
    return lines


async def stored_signals(session: AsyncSession, now: datetime, max_rows: int) -> list[MatchSignal]:
    since = now - timedelta(days=REPLAY_DAYS)
    rows = await session.execute(
        select(
            db.Signal.source_id,
            db.Signal.kind,
            db.Signal.severity,
            db.Signal.title,
            db.Signal.classification,
            db.Signal.entity_refs,
            db.Signal.testing,
        )
        .where(db.Signal.received_at >= since, db.Signal.received_at <= now)
        .order_by(db.Signal.received_at.desc())
        .limit(max_rows)
    )
    return [
        MatchSignal(
            source_id=str(r.source_id),
            kind=SignalKind(r.kind),
            severity=SignalSeverity(r.severity),
            title=str(r.title),
            classification=Classification(r.classification),
            entity_ids=tuple(str(e) for e in r.entity_refs),
            testing=bool(r.testing),
        )
        for r in rows
    ]


async def in_force_rows(session: AsyncSession) -> list[tuple[db.Suppression, frozenset[Role]]]:
    rows = list(
        await session.scalars(
            select(db.Suppression)
            .where(db.Suppression.state.in_(IN_FORCE))
            .order_by(db.Suppression.id)
        )
    )
    revisions = {
        (r.suppression_id, r.revision): r
        for r in await session.scalars(
            select(db.SuppressionRevision).where(
                db.SuppressionRevision.suppression_id.in_([r.id for r in rows] or [""])
            )
        )
    }
    found: list[tuple[db.Suppression, frozenset[Role]]] = []
    for row in rows:
        revision = revisions.get((row.id, row.revision))
        values = revision.requester_roles if revision is not None else []
        found.append((row, frozenset(Role(v) for v in values if v in set(Role))))
    return found


async def detection_lines(
    session: AsyncSession,
    before: CompiledDetection,
    after: CompiledDetection,
    now: datetime,
    *,
    max_rows: int,
) -> list[ImpactDiffLine]:
    """The replay and the suppressions outside the candidate's guardrails, in system scope."""
    async with system_writes(session):
        signals = await stored_signals(session, now, max_rows)
        rows = await in_force_rows(session)
    return [
        *replay_lines(signals, before.standing, after.standing),
        *outside_lines(rows, before, after),
    ]
