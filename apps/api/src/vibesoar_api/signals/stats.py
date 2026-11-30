"""Source statistics from the ``SECURITY DEFINER`` function ``signal_stats()`` (ADR 0013).

Counts only: no signal row, title, entity or work item ever leaves this module, which is
why ``platform_admin`` may call it. The windows are fixed (24 hourly buckets ending with
the current hour, or 30 daily buckets ending today), so nobody can ask for more than the
database allows (at most 32 days).

Per source and bucket:

- ``received``: items received and accepted: stored signals plus duplicates.
- ``suppressed``: suppressed signals plus duplicates (a duplicate is suppressed, counted,
  never stored twice). ``correlated`` and ``falsePositive`` as stored.
- ``duplicates``: the duplicates on their own (already part of ``received`` and
  ``suppressed``).
- ``errors``: items rejected at the boundary (malformed). ``errorRate`` =
  errors / (received + errors), over the window.
- ``lagSeconds``: the median lag of the latest bucket with signals, so a growing lag shows
  at once.
- ``lastReceivedAt`` is rounded down to the report's bucket (hour or day), and for the
  sensitive sources (``portal``, ``report-phishing``, ``dlp-gateway``) counts from 1 to 4
  are reported as 0 (per bucket and in total), so the statistics never reveal a single
  person's report or DLP hit (review L4). Health is computed from the exact figures.
- ``state`` (health, from the last 24 hours): ``down`` when only errors arrived in the
  last three hours, or a continuous source went silent for ten times its usual gap
  (at least 30 minutes, or nothing at all for 24 hours); ``degraded`` when the error
  rate of the last three hours is 5 % or more or the latest lag is 15 minutes or more;
  else ``ok``.
"""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.signals import sources
from vibesoar_contracts.enums import ConnectorState
from vibesoar_contracts.signals import (
    SignalCountBucket,
    SourceStats,
    SourceStatsQuery,
    SourceStatsReport,
    StatsBucket,
)

HOUR = timedelta(hours=1)
DAY = timedelta(days=1)
RECENT = timedelta(hours=3)
DEGRADED_ERROR_RATE = 0.05
DEGRADED_LAG_SECONDS = 15 * 60
SILENCE_FACTOR = 10
MIN_SILENCE = timedelta(minutes=30)
SENSITIVE_SOURCES = frozenset({"portal", "report-phishing", "dlp-gateway"})
SMALL_COUNT = 5

_STATS = text(
    "SELECT source_id, bucket_start, received, correlated, suppressed, false_positive, "
    "rejected, duplicates, lag_median_seconds, last_received_at "
    "FROM signal_stats(:start, :end, :bucket, :source)"
)


@dataclass
class _Bucket:
    start: datetime
    received: int = 0
    correlated: int = 0
    suppressed: int = 0
    false_positive: int = 0
    errors: int = 0
    duplicates: int = 0
    lag: float | None = None
    last: datetime | None = None


@dataclass
class _Source:
    buckets: dict[datetime, _Bucket] = field(default_factory=dict)


def window(bucket: StatsBucket, now: datetime) -> tuple[datetime, datetime, timedelta, int]:
    """(start, end, step, count) of the report's buckets."""
    hour = now.replace(minute=0, second=0, microsecond=0)
    if bucket is StatsBucket.HOUR:
        end = hour + HOUR
        return end - 24 * HOUR, end, HOUR, 24
    end = hour.replace(hour=0) + DAY
    return end - 30 * DAY, end, DAY, 30


async def _rows(
    session: AsyncSession, start: datetime, end: datetime, bucket: StatsBucket, source: str | None
) -> dict[str, _Source]:
    result: dict[str, _Source] = defaultdict(_Source)
    rows = await session.execute(
        _STATS, {"start": start, "end": end, "bucket": bucket.value, "source": source}
    )
    for row in rows:
        source_id = str(row.source_id)
        start_at: datetime = row.bucket_start
        duplicates = int(row.duplicates)
        result[source_id].buckets[start_at] = _Bucket(
            start=start_at,
            received=int(row.received) + duplicates,
            correlated=int(row.correlated),
            suppressed=int(row.suppressed) + duplicates,
            false_positive=int(row.false_positive),
            errors=int(row.rejected),
            duplicates=duplicates,
            lag=None if row.lag_median_seconds is None else float(row.lag_median_seconds),
            last=row.last_received_at,
        )
    return result


def _latest_lag(data: _Source) -> int | None:
    for start in sorted(data.buckets, reverse=True):
        lag = data.buckets[start].lag
        if lag is not None:
            return max(0, round(lag))
    return None


def _last(data: _Source) -> datetime | None:
    found = [b.last for b in data.buckets.values() if b.last is not None]
    return max(found) if found else None


def health(info: sources.SourceInfo, day: _Source, now: datetime) -> ConnectorState:
    recent = [b for b in day.buckets.values() if b.start >= now - RECENT]
    recent_received = sum(b.received for b in recent)
    recent_errors = sum(b.errors for b in recent)
    if recent_errors and not recent_received:
        return ConnectorState.DOWN
    last = _last(day)
    if info.continuous:
        received = sum(b.received for b in day.buckets.values())
        if last is None or received == 0:
            return ConnectorState.DOWN
        usual_gap = DAY / received
        if now - last > max(MIN_SILENCE, usual_gap * SILENCE_FACTOR):
            return ConnectorState.DOWN
    seen = recent_received + recent_errors
    if seen and recent_errors / seen >= DEGRADED_ERROR_RATE:
        return ConnectorState.DEGRADED
    lag = _latest_lag(day)
    if lag is not None and lag >= DEGRADED_LAG_SECONDS:
        return ConnectorState.DEGRADED
    return ConnectorState.OK


def _floor(at: datetime | None, bucket: StatsBucket) -> datetime | None:
    if at is None:
        return None
    hour = at.replace(minute=0, second=0, microsecond=0)
    return hour if bucket is StatsBucket.HOUR else hour.replace(hour=0)


def _shown(value: int, sensitive: bool) -> int:
    return 0 if sensitive and 0 < value < SMALL_COUNT else value


async def report(
    session: AsyncSession, query: SourceStatsQuery, now: datetime
) -> SourceStatsReport:
    start, end, step, count = window(query.bucket, now)
    data = await _rows(session, start, end, query.bucket, query.source_id)
    day_start, day_end, _, _ = window(StatsBucket.HOUR, now)
    day = (
        data
        if query.bucket is StatsBucket.HOUR
        else await _rows(session, day_start, day_end, StatsBucket.HOUR, query.source_id)
    )
    known = sources.known()
    ids = set(data) | set(day)
    if query.source_id is not None:
        ids = {query.source_id} if query.source_id in known or query.source_id in ids else set()
    else:
        ids |= set(known)
    stats: list[SourceStats] = []
    for source_id in sorted(ids):
        info = sources.info(source_id)
        mine = data.get(source_id, _Source())
        buckets = [
            mine.buckets.get(start + i * step, _Bucket(start=start + i * step))
            for i in range(count)
        ]
        sensitive = source_id in SENSITIVE_SOURCES

        def shown(value: int, *, sensitive: bool = sensitive) -> int:
            return _shown(value, sensitive)

        received = shown(sum(b.received for b in buckets))
        errors = shown(sum(b.errors for b in buckets))
        stats.append(
            SourceStats(
                source_id=source_id,
                product=info.product[:100],
                state=health(info, day.get(source_id, _Source()), now),
                last_received_at=_floor(_last(mine), query.bucket),
                received=received,
                correlated=shown(sum(b.correlated for b in buckets)),
                suppressed=shown(sum(b.suppressed for b in buckets)),
                false_positive=shown(sum(b.false_positive for b in buckets)),
                errors=errors,
                duplicates=shown(sum(b.duplicates for b in buckets)),
                error_rate=round(errors / (received + errors), 4) if received + errors else 0.0,
                lag_seconds=_latest_lag(mine),
                buckets=[
                    SignalCountBucket(
                        start=b.start,
                        received=shown(b.received),
                        correlated=shown(b.correlated),
                        suppressed=shown(b.suppressed),
                        false_positive=shown(b.false_positive),
                        errors=shown(b.errors),
                        duplicates=shown(b.duplicates),
                    )
                    for b in buckets
                ],
            )
        )
    return SourceStatsReport(
        bucket=query.bucket, from_=start, to=end, generated_at=now, sources=stats
    )
