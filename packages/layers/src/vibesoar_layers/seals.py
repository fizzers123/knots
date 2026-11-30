"""Seals: per source and hour, the count and the root hash, in the audit chain (L16).

:func:`seal_hour` writes one ``bronze_seals`` row and one ``bronze.sealed`` outbox event
(so one audit record, in the hash chain and the signed checkpoints) for one source and a
whole UTC hour that has ended. It is idempotent per source and hour: a second call, or a
concurrent one, returns the existing seal and writes nothing. The root hash is
:func:`vibesoar_layers.bronze.root_hash` over the hour's ``(id, payload_sha256)`` pairs;
canary rows are not sealed (they are purged after 2 days, inside days that stay).

:func:`hours_to_seal` finds the hours to seal by their **rows** (non-canary rows of
``bronze_events``, however they were written) as well as by ``bronze_counters``, so a row
written past the writer, without a counter, is sealed too.

:func:`verify` recomputes every seal of a window: each row re-hashed, the hour's count and
root compared with the seal. A sealed day older than the retention whose partition was
dropped counts as ``purged``; a sealed day within retention without its partition fails
(``partition_missing``). An hour with non-canary rows and no seal, older than the hour
before last (the seal task's lag, :data:`SEAL_LAG`), fails as ``unsealed_hour``. Each
failed hour writes one ``bronze.integrity_failed`` event.

Both run as ``app_rw`` in system scope, in the caller's transaction.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Final
from uuid import UUID, uuid4

import structlog
from sqlalchemy import DateTime, Select, func, select, union
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.layers import AUDIT_BRONZE_SEALED
from vibesoar_db.models import BronzeCounter, BronzeEvent, BronzeSeal, OutboxEvent
from vibesoar_layers.bronze import (
    AGGREGATE,
    DAY,
    HOUR,
    HourDigest,
    IntegrityCheck,
    day_of,
    day_start,
    hour_digest,
    hour_of,
    record_integrity_failure,
    root_hash,
    row_check,
    seal_check,
    utcnow,
)
from vibesoar_layers.retention import partition_days
from vibesoar_layers.settings import BronzeSettings

log = structlog.get_logger("vibesoar.layers")

SEAL_LAG: Final = timedelta(hours=2)
"""The seal task seals up to the hour before last: the hour that began 2 hours before the
current one (the last hour stays open for late commits)."""


@dataclass(frozen=True, slots=True)
class SealResult:
    source_id: str
    hour: datetime
    row_count: int
    root_sha256: str
    audit_event_id: UUID
    created: bool
    """False: the hour was sealed before (nothing written)."""


def _whole_hour(hour: datetime) -> datetime:
    if hour.tzinfo is None or hour.utcoffset() is None:
        msg = "hour must be timezone aware"
        raise ValueError(msg)
    if hour_of(hour) != hour:
        msg = "a seal covers a whole UTC hour"
        raise ValueError(msg)
    return hour.astimezone(UTC)


async def _existing(session: AsyncSession, source_id: str, hour: datetime) -> SealResult | None:
    seal = (
        await session.execute(
            select(BronzeSeal.row_count, BronzeSeal.root_sha256, BronzeSeal.audit_event_id).where(
                BronzeSeal.source_id == source_id, BronzeSeal.hour == hour
            )
        )
    ).first()
    if seal is None:
        return None
    row_count, root, event_id = seal
    return SealResult(source_id, hour, row_count, root, event_id, created=False)


async def seal_hour(
    session: AsyncSession, source: str, hour: datetime, *, now: datetime | None = None
) -> SealResult:
    """Seal ``source``'s ``hour`` once it has ended (see the module docstring). When nothing
    is inserted, a concurrent seal of the same hour won."""
    hour = _whole_hour(hour)
    if (now if now is not None else utcnow()) < hour + HOUR:
        msg = "an hour is sealed after it ended"
        raise ValueError(msg)
    found = await _existing(session, source, hour)
    if found is not None:
        return found
    digest = await hour_digest(session, source, hour)
    event_id = uuid4()
    inserted = await session.scalar(
        pg_insert(BronzeSeal)
        .values(
            source_id=source,
            hour=hour,
            row_count=digest.row_count,
            root_sha256=digest.root_sha256,
            audit_event_id=event_id,
        )
        .on_conflict_do_nothing()
        .returning(BronzeSeal.source_id)
    )
    if inserted is None:
        found = await _existing(session, source, hour)
        if found is None:  # pragma: no cover - the conflict names an existing row
            msg = "the seal of this hour vanished"
            raise RuntimeError(msg)
        return found
    session.add(
        OutboxEvent(
            event_id=event_id,
            event_type=AUDIT_BRONZE_SEALED,
            aggregate_type=AGGREGATE,
            aggregate_id=f"{source}:{hour.isoformat()}",
            actor_id=None,
            payload={
                "sourceId": source,
                "hour": hour.isoformat(),
                "rowCount": digest.row_count,
                "rootSha256": digest.root_sha256,
            },
        )
    )
    log.info("bronze hour sealed", source=source, hour=hour.isoformat(), rows=digest.row_count)
    return SealResult(source, hour, digest.row_count, digest.root_sha256, event_id, created=True)


def last_sealable(now: datetime) -> datetime:
    """The last hour the seal task seals at ``now``: the hour before last."""
    return hour_of(now) - SEAL_LAG


async def hours_to_seal(
    session: AsyncSession,
    start: datetime,
    end: datetime,
    *,
    sources: Sequence[str] | None = None,
    counters: bool = True,
) -> list[tuple[str, datetime]]:
    """The ``(source, hour)`` pairs with ``start <= hour < end`` that hold Bronze and have
    no seal, oldest first.

    An hour holds Bronze when it has a non-canary row in ``bronze_events``, whoever wrote
    it (the writer, or plain SQL past it, which adds no counter), or, with ``counters``,
    a ``bronze_counters`` row (an hour of canary rows only is sealed with 0 rows).
    """
    hour = func.date_trunc("hour", BronzeEvent.received_at, "UTC", type_=DateTime(timezone=True))
    found: list[Select[str, datetime]] = [
        select(BronzeEvent.source_id, hour.label("hour"))
        .where(
            BronzeEvent.received_at >= start,
            BronzeEvent.received_at < end,
            BronzeEvent.testing.is_(False),
            *([BronzeEvent.source_id.in_(list(sources))] if sources is not None else []),
        )
        .group_by(BronzeEvent.source_id, hour)
    ]
    if counters:
        found.append(
            select(BronzeCounter.source_id, BronzeCounter.hour.label("hour")).where(
                BronzeCounter.hour >= start,
                BronzeCounter.hour < end,
                *([BronzeCounter.source_id.in_(list(sources))] if sources is not None else []),
            )
        )
    held = union(*found).subquery() if len(found) > 1 else found[0].subquery()
    sealed = (
        select(BronzeSeal.source_id)
        .where(BronzeSeal.source_id == held.c.source_id, BronzeSeal.hour == held.c.hour)
        .exists()
    )
    rows = await session.execute(
        select(held.c.source_id, held.c.hour)
        .where(~sealed)
        .distinct()
        .order_by(held.c.hour, held.c.source_id)
    )
    return [(str(source_id), at.astimezone(UTC)) for source_id, at in rows]


async def sources_to_seal(session: AsyncSession, hour: datetime) -> list[str]:
    """The sources with Bronze in ``hour`` (see :func:`hours_to_seal`) not sealed yet."""
    hour = _whole_hour(hour)
    return [source_id for source_id, _hour in await hours_to_seal(session, hour, hour + HOUR)]


class HourStatus(StrEnum):
    INTACT = "intact"
    FAILED = "failed"
    PURGED = "purged"
    """The day is older than the retention and its partition was dropped."""


@dataclass(frozen=True, slots=True)
class HourCheck:
    source_id: str
    hour: datetime
    status: HourStatus
    check: IntegrityCheck | None = None


@dataclass(frozen=True, slots=True)
class VerifyReport:
    hours: tuple[HourCheck, ...]

    def _count(self, status: HourStatus) -> int:
        return sum(1 for h in self.hours if h.status is status)

    @property
    def intact(self) -> int:
        return self._count(HourStatus.INTACT)

    @property
    def failed(self) -> int:
        return self._count(HourStatus.FAILED)

    @property
    def purged(self) -> int:
        return self._count(HourStatus.PURGED)

    @property
    def ok(self) -> bool:
        return self.failed == 0


async def _check_hour(
    session: AsyncSession, source_id: str, hour: datetime, row_count: int, root: str
) -> IntegrityCheck | None:
    rows = (
        await session.execute(
            select(
                BronzeEvent.id,
                BronzeEvent.payload,
                BronzeEvent.payload_bytes,
                BronzeEvent.payload_sha256,
                BronzeEvent.testing,
            ).where(
                BronzeEvent.source_id == source_id,
                BronzeEvent.received_at >= hour,
                BronzeEvent.received_at < hour + HOUR,
            )
        )
    ).all()
    for _id, payload, size, sha, _testing in rows:
        check = row_check(payload, size, sha)
        if check is not None:
            return check
    sealed = [(i, sha) for i, _p, _s, sha, testing in rows if not testing]
    return seal_check(HourDigest(len(sealed), root_hash(sealed)), row_count, root)


async def verify(
    session: AsyncSession,
    start: datetime,
    end: datetime,
    *,
    sources: Sequence[str] | None = None,
    settings: BronzeSettings | None = None,
    now: datetime | None = None,
    record: bool = True,
) -> VerifyReport:
    """Check every seal with ``start <= hour < end`` (optionally of ``sources`` only), and
    fail every hour in the window with non-canary rows and no seal that the seal task
    should have sealed by now (older than the hour before last): ``unsealed_hour``.

    ``record``: one ``bronze.integrity_failed`` event per failed hour, in this session.
    """
    settings = settings if settings is not None else BronzeSettings()
    moment = now if now is not None else utcnow()
    horizon = moment - timedelta(days=settings.retention_days)
    query = select(
        BronzeSeal.source_id, BronzeSeal.hour, BronzeSeal.row_count, BronzeSeal.root_sha256
    )
    query = query.where(BronzeSeal.hour >= start, BronzeSeal.hour < end)
    if sources is not None:
        query = query.where(BronzeSeal.source_id.in_(list(sources)))
    seals = (await session.execute(query.order_by(BronzeSeal.hour, BronzeSeal.source_id))).all()
    days = await partition_days(session)
    checks: list[HourCheck] = []
    for source_id, sealed_hour, row_count, root in seals:
        hour = sealed_hour.astimezone(UTC)
        day = day_of(hour)
        if day not in days:
            if day_start(day) + DAY <= horizon:
                checks.append(HourCheck(source_id, hour, HourStatus.PURGED))
                continue
            check: IntegrityCheck | None = IntegrityCheck.PARTITION_MISSING
        else:
            check = await _check_hour(session, source_id, hour, row_count, root)
        if check is None:
            checks.append(HourCheck(source_id, hour, HourStatus.INTACT))
            continue
        checks.append(HourCheck(source_id, hour, HourStatus.FAILED, check))
    due = min(end, last_sealable(moment))
    if start < due:
        for source_id, hour in await hours_to_seal(
            session, start, due, sources=sources, counters=False
        ):
            checks.append(
                HourCheck(source_id, hour, HourStatus.FAILED, IntegrityCheck.UNSEALED_HOUR)
            )
    checks.sort(key=lambda c: (c.hour, c.source_id))
    if record:
        for failed in checks:
            if failed.check is not None:
                record_integrity_failure(session, failed.source_id, failed.hour, failed.check)
    report = VerifyReport(tuple(checks))
    log.info(
        "bronze seals verified",
        intact=report.intact,
        failed=report.failed,
        purged=report.purged,
    )
    return report
