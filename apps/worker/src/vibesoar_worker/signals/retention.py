"""Retention of signals no work item links to (ADR 0013).

Unlinked signals (``ticket_id IS NULL``: new, suppressed and false positive) received
more than ``VIBESOAR_SIGNALS_RETENTION_DAYS`` ago (default 90, as long as the intake
accepts an item at all, ``max_age_days``) are deleted by the daily task
``vibesoar.signals.purge``, in batches so a large backlog never holds one long
transaction. The intake counters (rejected, duplicates) of the same hours go with them,
so the statistics of an hour are either complete or gone. Signals linked to a work item
are kept as long as the work item.

**Legal holds** (AN-024, ADR 0029 IR7): a signal that a hold holds
(``legal_hold_active('signal', id)``) is never selected, linked or not; it stays until its
hold is released, and the normal retention runs from then. The database's delete guard on
``signals`` (migration 0053) refuses a held signal anyway, so a held row can never make a
batch fail: it is simply not in it.

The purge logs the cutoff and the counts only and counts the deleted rows in
``vibesoar_signals_purged_total``; it never reads a signal's content.

**Bronze** (ADR 0019 sections 3.4 and 3.5, LY-011), whether or not the intake writes it
now (rows written before must still be sealed and purged):

- :func:`purge_bronze`, in the same daily task: whole UTC days older than
  ``VIBESOAR_BRONZE_RETENTION_DAYS`` (14) are dropped through ``bronze_purge``, the rows
  of linked signals copied to ``bronze_evidence`` first; canary rows after 2 days; one
  ``bronze.purged`` audit event per source and day (``vibesoar_layers.retention``). While
  an external layer backend is loaded, its adapter first counts the rows the purge drops
  before they were shipped as gaps (:class:`GapRecorder`, LY-031), in the same
  transaction and with the same cutoff.
- :func:`seal_due`, hourly (``vibesoar.layers.seal``): every source and hour with Bronze
  rows and no seal yet, from the start of the retention up to **the hour before last**,
  gets its seal (count and root hash, one ``bronze.sealed`` audit record). The hours are
  found by their rows (``vibesoar_layers.seals.hours_to_seal``), not by the counters
  alone, so a row written past the writer is sealed too. An hour is never sealed while
  the intake may still commit into it, and an hour missed while the worker was down is
  sealed on the next run.
- :func:`ensure_bronze_partitions`, daily (``vibesoar.layers.partitions``): today and 7
  days ahead.

``bronze_purge`` and ``bronze_ensure_partitions`` give up after 2 seconds when a long
reader holds ``bronze_events`` (``lock_not_available``, migration 0024), so the intake
never queues behind their ``ACCESS EXCLUSIVE`` request. :func:`purge_bronze` and
:func:`ensure_bronze_partitions` then log the deferral and return nothing done; the next
run does it. The writer's own partition creation is inside the intake's savepoint: one
counted failed Bronze write (``write_failed``), never a failed batch.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, Protocol, runtime_checkable

import structlog
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import Boolean, String, cast, delete, false, func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.layers import BUILTIN_BACKEND
from vibesoar_contracts.legal_holds import LegalHoldObjectKind
from vibesoar_db.models import Signal, SignalIntakeCounter
from vibesoar_layers import retention as bronze_retention
from vibesoar_layers.backend import PurgeReport as BronzePurgeReport
from vibesoar_layers.bronze import hour_of
from vibesoar_layers.seals import hours_to_seal, last_sealable, seal_hour
from vibesoar_layers.settings import BronzeSettings, load_settings
from vibesoar_worker.signals import metrics, store

log = structlog.get_logger("vibesoar.signals")


class RetentionSettings(BaseSettings):
    """``VIBESOAR_SIGNALS_RETENTION_DAYS`` and ``VIBESOAR_SIGNALS_PURGE_BATCH``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_SIGNALS_", env_file=".env", extra="ignore", frozen=True
    )

    retention_days: int = Field(default=90, ge=31, le=3650)
    """At least 31 days, so the 30-day sources dashboard always has its history."""
    purge_batch: int = Field(default=5000, ge=100, le=100_000)


@dataclass(frozen=True)
class PurgeReport:
    cutoff: datetime
    signals: int
    counter_hours: int


async def purge_unlinked(
    sessions: async_sessionmaker[AsyncSession],
    *,
    now: datetime,
    settings: RetentionSettings | None = None,
) -> PurgeReport:
    """Delete unlinked signals and intake counters older than the retention."""
    settings = settings if settings is not None else RetentionSettings()
    cutoff = store.hour_of(now - timedelta(days=settings.retention_days))
    signals = 0
    while True:
        async with sessions() as session, session.begin():
            await store.scope(session)
            oldest = (
                select(Signal.id)
                .where(
                    Signal.ticket_id.is_(None),
                    Signal.received_at < cutoff,
                    func.legal_hold_active(
                        LegalHoldObjectKind.SIGNAL.value, cast(Signal.id, String), type_=Boolean
                    ).is_(false()),
                )
                .order_by(Signal.received_at)
                .limit(settings.purge_batch)
            )
            deleted = (
                await session.scalars(
                    delete(Signal).where(Signal.id.in_(oldest)).returning(Signal.id)
                )
            ).all()
        signals += len(deleted)
        if len(deleted) < settings.purge_batch:
            break
    async with sessions() as session, session.begin():
        await store.scope(session)
        hours = (
            await session.scalars(
                delete(SignalIntakeCounter)
                .where(SignalIntakeCounter.bucket_start < cutoff)
                .returning(SignalIntakeCounter.bucket_start)
            )
        ).all()
    metrics.PURGED.inc(signals)
    log.info(
        "signals purged",
        cutoff=cutoff.isoformat(),
        signals=signals,
        counter_rows=len(hours),
        retention_days=settings.retention_days,
    )
    return PurgeReport(cutoff=cutoff, signals=signals, counter_hours=len(hours))


LOCK_NOT_AVAILABLE: Final = "55P03"
"""``lock_not_available``: ``bronze_purge`` and ``bronze_ensure_partitions`` give up after
2 seconds behind a long reader of ``bronze_events`` (migration 0024)."""


def _lock_timeout(error: DBAPIError) -> bool:
    return getattr(error.orig, "sqlstate", None) == LOCK_NOT_AVAILABLE


@runtime_checkable
class GapRecorder(Protocol):
    """An external backend's adapter that counts, in the purge's transaction and right
    before it, the rows the purge drops before they were shipped (``layers.gap_recorded``,
    ``bronze_counters.gaps``; LY-031's ``DatabricksAdapter.record_gaps``)."""

    async def record_gaps(
        self, session: AsyncSession, *, retention_days: int, before: datetime | None = None
    ) -> int: ...


async def purge_bronze(
    sessions: async_sessionmaker[AsyncSession],
    *,
    settings: BronzeSettings | None = None,
    gaps: GapRecorder | None = None,
) -> BronzePurgeReport:
    """Drop the Bronze days older than the retention, with the evidence copy (one
    transaction: the partitions are dropped together with their audit events, and the
    gaps of a loaded external backend are counted first). Behind a long reader nothing is
    purged (the gaps go with the rollback); the next daily run purges these days, so the
    intake never queues behind the purge."""
    settings = settings if settings is not None else load_settings()
    try:
        async with sessions() as session, session.begin():
            await store.scope(session)
            if gaps is not None:
                await gaps.record_gaps(session, retention_days=settings.retention_days)
            return await bronze_retention.purge(session, settings=settings)
    except DBAPIError as error:
        if not _lock_timeout(error):
            raise
    log.warning("bronze purge deferred", reason="lock_timeout")
    return BronzePurgeReport(BUILTIN_BACKEND, ())


async def ensure_bronze_partitions(sessions: async_sessionmaker[AsyncSession]) -> int:
    """Create the missing Bronze partitions of today and 7 days ahead; how many (0 while
    a long reader holds ``bronze_events``: the next run creates them, and the writer
    creates a missing day itself)."""
    try:
        async with sessions() as session, session.begin():
            await store.scope(session)
            created = await bronze_retention.ensure_partitions(session)
    except DBAPIError as error:
        if not _lock_timeout(error):
            raise
        log.warning("bronze partitions deferred", reason="lock_timeout")
        return 0
    log.info("bronze partitions ensured", created=created)
    return created


@dataclass(frozen=True)
class SealRun:
    up_to: datetime
    """The last hour sealed (the hour before last)."""
    sealed: int
    rows: int


async def seal_due(
    sessions: async_sessionmaker[AsyncSession],
    *,
    now: datetime | None = None,
    settings: BronzeSettings | None = None,
) -> SealRun:
    """Seal every source and hour with Bronze rows and no seal, from the start of the
    retention up to the hour before last; one transaction per hour (idempotent)."""
    settings = settings if settings is not None else load_settings()
    moment = now if now is not None else datetime.now(UTC)
    last = last_sealable(moment)
    first = hour_of(moment) - timedelta(days=settings.retention_days + 1)
    async with sessions() as session, session.begin():
        await store.scope(session)
        due = await hours_to_seal(session, first, last + timedelta(hours=1))
    by_hour: dict[datetime, list[str]] = {}
    for source_id, hour in due:
        by_hour.setdefault(hour, []).append(source_id)
    count = rows = 0
    for hour, sources in sorted(by_hour.items()):
        async with sessions() as session, session.begin():
            await store.scope(session)
            for source_id in sources:
                result = await seal_hour(session, source_id, hour, now=moment)
                if result.created:
                    count += 1
                    rows += result.row_count
    log.info("bronze hours sealed", up_to=last.isoformat(), sealed=count, rows=rows)
    return SealRun(up_to=last, sealed=count, rows=rows)
