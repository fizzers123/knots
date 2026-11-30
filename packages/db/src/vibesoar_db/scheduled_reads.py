"""The pure rules of ``scheduled_reads`` (migration 0033, NB-041): the latest scheduled read
of a source and whether its Gold consumers treat the source as degraded.

Moved from ``vibesoar_worker.capability_data.runtime`` for NB-042, so the API (the firewall
gateway on ``gold``) and the worker read a source's health by the same rule; the worker's
runtime re-exports them unchanged. Reads only, in the caller's sessions (system scope for
``scheduled_reads`` and ``silver_outcomes``, which are forced RLS)."""

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from datetime import datetime, timedelta
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db import models as db

type Sessions = Callable[[], AbstractAsyncContextManager[AsyncSession]]
"""A session factory (``async_sessionmaker``); each read opens one transaction."""

READ_SUCCEEDED: Final = "succeeded"
STALE_INTERVALS: Final = 3
"""A source whose last successful scheduled read is older than this many intervals is
degraded for its Gold consumers (a missed read or two are not an outage)."""
SCHEMA: Final = "schema"


async def last_read(sessions: Sessions, source: str) -> db.ScheduledRead | None:
    """The source's row of ``scheduled_reads``, or ``None`` before its first read."""
    async with sessions() as session, session.begin():
        found = await session.get(db.ScheduledRead, source)
        if found is not None:
            session.expunge(found)
        return found


def read_degraded(row: db.ScheduledRead | None, rejected: bool, now: datetime) -> bool:
    """Whether a Gold consumer treats the source as degraded, as today's consumers do when
    their own read of it fails or the product answers garbage: no successful scheduled read
    yet, the latest one failed, the last success is older than :data:`STALE_INTERVALS`
    intervals, or the items of the latest successful read had a schema rejection."""
    if row is None or row.status != READ_SUCCEEDED or row.succeeded_at is None:
        return True
    if now - row.succeeded_at > timedelta(seconds=STALE_INTERVALS * row.every_seconds):
        return True
    return rejected


async def schema_rejected(sessions: Sessions, source: str, since: datetime) -> bool:
    """Whether a Silver notebook rejected an item of ``source`` sealed at or after
    ``since`` for its schema (``silver_outcomes``)."""
    statement = select(
        select(db.SilverOutcome.item_id)
        .join(
            db.BronzeEvent,
            (db.BronzeEvent.received_at == db.SilverOutcome.received_at)
            & (db.BronzeEvent.id == db.SilverOutcome.item_id),
        )
        .where(
            db.BronzeEvent.source_id == source,
            db.SilverOutcome.reason == SCHEMA,
            db.SilverOutcome.received_at >= since,
        )
        .exists()
    )
    async with sessions() as session, session.begin():
        return bool(await session.scalar(statement))


async def source_degraded(sessions: Sessions, source: str, now: datetime) -> bool:
    """:func:`read_degraded` of ``source`` from ``scheduled_reads`` and ``silver_outcomes``."""
    row = await last_read(sessions, source)
    rejected = False
    if row is not None and row.succeeded_at is not None:
        rejected = await schema_rejected(sessions, source, row.succeeded_at)
    return read_degraded(row, rejected, now)


__all__ = [
    "READ_SUCCEEDED",
    "SCHEMA",
    "STALE_INTERVALS",
    "last_read",
    "read_degraded",
    "schema_rejected",
    "source_degraded",
]
