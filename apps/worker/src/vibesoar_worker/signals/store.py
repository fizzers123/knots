"""The signal store: insert validated signals, tell re-reads from duplicates, count.

- The id of a signal is UUIDv5 of the source and the transport item
  (``detection.store.signal_id``). Reading the same item again (an overlapping cursor, a
  restart, a second worker) conflicts on the primary key: a **re-read**, ignored.
- A *different* item with an external id the source already delivered conflicts on
  ``UNIQUE (source_id, external_id)``: a **duplicate**, counted per source and hour in
  ``signal_intake_counters``, never stored twice and never dropped silently.
- Rejected items are counted there too. Their payload is never stored or logged (the
  Bronze copy of a committed item is :mod:`vibesoar_layers`' store, written by the intake
  in the same transaction).
- A **reprocess run** (LAYERS L9) records the origins of its new signals itself, marked
  ``reprocessed`` (:func:`record_reprocessed_origins`): ``signal_flow_origins`` is
  insert-only, so the mark is set at insert or never.

Everything runs in system scope (the worker is a system writer under RLS).
"""

import uuid
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from sqlalchemy import func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.signals import Signal
from vibesoar_db.models import (
    CanaryRun,
    OutboxEvent,
    SignalFlowOrigin,
    SignalIntakeCounter,
    SignalSourceCursor,
    Ticket,
)
from vibesoar_db.models import Signal as SignalRow
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy.testing import CanaryRegistration

CANARY_IMPERSONATION_EVENT = "signal.canary_impersonation"
"""Audit event of a signal that looks like a canary without a registration (LR-1)."""


class CounterMode(StrEnum):
    ADD = "add"
    """Live intake: add to the hour's counts."""
    MAX = "max"
    """Backfill: the run computed the hour's full count; keep the larger value, so a
    second run never counts twice."""


@dataclass(frozen=True)
class CursorUpdate:
    """Where reading a source continues: items published at or after ``at``, except the
    ``boundary_ids`` already processed at exactly ``at``."""

    at: datetime
    boundary_ids: frozenset[str]


@dataclass(frozen=True)
class StoreResult:
    inserted: list[str]
    refetched: list[str]
    duplicates: list[str]


def hour_of(at: datetime) -> datetime:
    return at.replace(minute=0, second=0, microsecond=0)


async def scope(session: AsyncSession) -> None:
    await apply_system_scope(session)


async def insert_signals(session: AsyncSession, signals: Sequence[Signal]) -> StoreResult:
    """Insert ``signals``; classify the ones not inserted into re-reads and duplicates."""
    if not signals:
        return StoreResult([], [], [])
    rows = [
        {
            "id": uuid.UUID(s.id),
            "source_id": s.source_id,
            "external_id": s.external_id,
            "kind": s.kind,
            "severity": s.severity,
            "title": s.title,
            "observed_at": s.observed_at,
            "received_at": s.received_at,
            "entity_refs": list(s.entity_refs),
            "ticket_id": s.ticket_id,
            "disposition": s.disposition,
            "classification": s.classification,
        }
        for s in signals
    ]
    inserted = {
        str(i)
        for i in await session.scalars(
            insert(SignalRow).values(rows).on_conflict_do_nothing().returning(SignalRow.id)
        )
    }
    missing = [s.id for s in signals if s.id not in inserted]
    existing: set[str] = set()
    if missing:
        existing = {
            str(i)
            for i in await session.scalars(
                select(SignalRow.id).where(SignalRow.id.in_([uuid.UUID(m) for m in missing]))
            )
        }
    return StoreResult(
        inserted=[s.id for s in signals if s.id in inserted],
        refetched=[i for i in missing if i in existing],
        duplicates=[i for i in missing if i not in existing],
    )


async def add_counts(
    session: AsyncSession,
    source_id: str,
    *,
    rejected: Iterable[datetime] = (),
    duplicates: Iterable[datetime] = (),
    mode: CounterMode = CounterMode.ADD,
) -> None:
    """Count rejected items and duplicates in the hour each was received."""
    rejected_by_hour = Counter(hour_of(at) for at in rejected)
    duplicates_by_hour = Counter(hour_of(at) for at in duplicates)
    buckets = sorted(set(rejected_by_hour) | set(duplicates_by_hour))
    if not buckets:
        return
    statement = insert(SignalIntakeCounter).values(
        [
            {
                "source_id": source_id,
                "bucket_start": bucket,
                "rejected": rejected_by_hour[bucket],
                "duplicates": duplicates_by_hour[bucket],
            }
            for bucket in buckets
        ]
    )
    table = SignalIntakeCounter.__table__
    if mode is CounterMode.ADD:
        values = {
            "rejected": table.c.rejected + statement.excluded.rejected,
            "duplicates": table.c.duplicates + statement.excluded.duplicates,
        }
    else:
        values = {
            "rejected": func.greatest(table.c.rejected, statement.excluded.rejected),
            "duplicates": func.greatest(table.c.duplicates, statement.excluded.duplicates),
        }
    await session.execute(
        statement.on_conflict_do_update(
            index_elements=[SignalIntakeCounter.source_id, SignalIntakeCounter.bucket_start],
            set_=values,
        )
    )


async def record_reprocessed_origins(
    session: AsyncSession,
    signal_ids: Sequence[uuid.UUID],
    flow_id: str,
    version: int,
    run_id: uuid.UUID,
) -> None:
    """The origins of signals a reprocess run stored, marked ``reprocessed`` (shown as
    late in the lineage). A signal that already has an origin keeps it."""
    if not signal_ids:
        return
    await session.execute(
        insert(SignalFlowOrigin)
        .values(
            [
                {
                    "signal_id": s,
                    "flow_id": flow_id,
                    "version": version,
                    "run_id": run_id,
                    "reprocessed": True,
                }
                for s in signal_ids
            ]
        )
        .on_conflict_do_nothing()
    )


async def ticket_exists(session: AsyncSession, ticket_id: str) -> bool:
    return (await session.scalar(select(Ticket.id).where(Ticket.id == ticket_id))) is not None


async def lock_source(session: AsyncSession, source_id: str) -> None:
    """One intake per source at a time, across worker processes."""
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
        {"key": f"vibesoar.signals:{source_id}"},
    )


async def load_cursor(session: AsyncSession, source_id: str) -> CursorUpdate | None:
    row = await session.scalar(
        select(SignalSourceCursor).where(SignalSourceCursor.source_id == source_id)
    )
    if row is None:
        return None
    return CursorUpdate(row.cursor_at, frozenset(str(i) for i in row.boundary_ids))


async def save_cursor(session: AsyncSession, source_id: str, cursor: CursorUpdate) -> None:
    """Move the cursor forward (never back, if two workers raced on one source)."""
    statement = insert(SignalSourceCursor).values(
        source_id=source_id, cursor_at=cursor.at, boundary_ids=sorted(cursor.boundary_ids)
    )
    table = SignalSourceCursor.__table__
    await session.execute(
        statement.on_conflict_do_update(
            index_elements=[SignalSourceCursor.source_id],
            set_={
                "cursor_at": func.greatest(table.c.cursor_at, statement.excluded.cursor_at),
                "boundary_ids": text(
                    "CASE WHEN EXCLUDED.cursor_at > signal_source_cursors.cursor_at "
                    "THEN EXCLUDED.boundary_ids "
                    "WHEN EXCLUDED.cursor_at = signal_source_cursors.cursor_at "
                    "THEN EXCLUDED.boundary_ids "
                    "ELSE signal_source_cursors.boundary_ids END"
                ),
                "updated_at": func.now(),
            },
        )
    )


async def canary_registrations(
    session: AsyncSession, signal_ids: Sequence[str], since: datetime
) -> dict[str, CanaryRegistration]:
    """The canary runs started since ``since`` that registered any of ``signal_ids``
    (LR-1), by signal id. ``canary_runs`` holds ids only, no RLS."""
    if not signal_ids:
        return {}
    rows = await session.execute(
        select(CanaryRun.id, CanaryRun.registered_signal_ids, CanaryRun.canary_entity_ids).where(
            CanaryRun.registered_signal_ids.overlap(list(signal_ids)),
            CanaryRun.started_at >= since,
        )
    )
    wanted = set(signal_ids)
    found: dict[str, CanaryRegistration] = {}
    for run_id, registered, entities in rows:
        registration = CanaryRegistration(
            run_id=str(run_id),
            signal_ids=frozenset(registered),
            entity_ids=frozenset(entities),
        )
        for sid in registration.signal_ids & wanted:
            found.setdefault(sid, registration)
    return found


async def mark_impersonation(session: AsyncSession, signal_ids: Sequence[str]) -> None:
    """Record ``integrity_reason = canary_impersonation`` on just inserted signals."""
    if signal_ids:
        await session.execute(
            update(SignalRow)
            .where(SignalRow.id.in_([uuid.UUID(i) for i in signal_ids]))
            .values(integrity_reason="canary_impersonation")
        )


def emit_impersonation(
    session: AsyncSession, signal: Signal, ticket_id: str | None, entity_kinds: Sequence[str]
) -> None:
    """``signal.canary_impersonation``: one audit record, and a system note on the work
    item the real signal opened or joined ("possible tampering"). Ids and entity kinds
    only, never a value (NFR-07)."""
    session.add(
        OutboxEvent(
            event_type=CANARY_IMPERSONATION_EVENT,
            aggregate_type="signal",
            aggregate_id=signal.id,
            actor_id=None,
            payload={
                "signalId": signal.id,
                "sourceId": signal.source_id,
                "ticketId": ticket_id,
                "reason": "canary_impersonation",
                "entityKinds": sorted(set(entity_kinds)),
                "verb": "flagged a signal that looks like a KNOTS canary but was not "
                "registered by one (possible tampering):",
                "object": "canary_impersonation",
            },
        )
    )
