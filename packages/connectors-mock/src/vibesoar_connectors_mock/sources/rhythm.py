"""A bank's daily rhythm: quiet nights, peaks on weekday mornings, slow weekends.

Everything here is deterministic: the number of items in an hour is drawn from a
generator seeded with the source and the hour, so the same hour always yields the same
items (the 30-day backfill can run twice and the live stream agrees with it).

Times are in UTC; the curve follows Zurich local time. The CET/CEST rule is computed here
(last Sunday of March and of October, 01:00 UTC), so no time zone database is needed in
an air-gapped installation (NFR-01).
"""

import math
import random
from datetime import UTC, datetime, timedelta

from vibesoar_connectors_mock.sources.catalog import SourceSpec

WEEKDAY_CURVE: tuple[float, ...] = (
    0.15, 0.12, 0.10, 0.10, 0.12, 0.25, 0.50, 1.30, 2.10, 2.30, 1.90, 1.60,
    1.00, 1.40, 1.60, 1.50, 1.30, 1.00, 0.65, 0.45, 0.35, 0.30, 0.25, 0.20,
)  # fmt: skip  # two rows of twelve hours, morning and afternoon
"""Relative activity per local hour on a working day: 08:00 to 10:00 is the peak."""
WEEKEND_CURVE: tuple[float, ...] = (
    0.40, 0.35, 0.30, 0.30, 0.30, 0.35, 0.45, 0.60, 0.80, 1.00, 1.20, 1.30,
    1.30, 1.30, 1.30, 1.30, 1.20, 1.10, 1.00, 0.90, 0.80, 0.70, 0.60, 0.50,
)  # fmt: skip  # two rows of twelve hours, morning and afternoon

HOUR = timedelta(hours=1)


def rng(*parts: object) -> random.Random:
    """A generator seeded from ``parts`` (string seeds are hashed with SHA-512, stable
    across runs and Python versions). Simulation only, never for security."""
    return random.Random("|".join(str(p) for p in parts))  # noqa: S311 simulation only, never for security


def _last_sunday(year: int, month: int) -> datetime:
    day = datetime(year, month + 1, 1, 1, tzinfo=UTC) - timedelta(days=1)
    return day - timedelta(days=(day.weekday() + 1) % 7)


def zurich_offset(at: datetime) -> timedelta:
    """UTC offset of Europe/Zurich at ``at``: +2 h in summer time, else +1 h."""
    utc = at.astimezone(UTC)
    summer = _last_sunday(utc.year, 3) <= utc < _last_sunday(utc.year, 10)
    return timedelta(hours=2 if summer else 1)


def local(at: datetime) -> datetime:
    """Zurich wall-clock time, as a naive datetime."""
    utc = at.astimezone(UTC)
    return (utc + zurich_offset(utc)).replace(tzinfo=None)


def floor_hour(at: datetime) -> datetime:
    return at.astimezone(UTC).replace(minute=0, second=0, microsecond=0)


def expected_per_hour(spec: SourceSpec, hour_start: datetime) -> float:
    """Expected number of items of ``spec`` in the hour starting at ``hour_start``."""
    wall = local(hour_start)
    weekend = wall.weekday() >= 5
    curve = WEEKEND_CURVE if weekend else WEEKDAY_CURVE
    shape = curve[wall.hour] / (sum(curve) / len(curve))
    shape = spec.flatness + (1 - spec.flatness) * shape
    daily = spec.weekday_volume * (spec.weekend_factor if weekend else 1.0)
    return daily / 24 * shape


def poisson(generator: random.Random, lam: float) -> int:
    """A Poisson draw (Knuth for small means, a rounded normal for large ones)."""
    if lam <= 0:
        return 0
    if lam > 50:
        return max(0, round(generator.gauss(lam, math.sqrt(lam))))
    limit = math.exp(-lam)
    count, product = 0, generator.random()
    while product > limit:
        count += 1
        product *= generator.random()
    return count


def items_in_hour(spec: SourceSpec, hour_start: datetime) -> int:
    return poisson(
        rng(spec.id, "count", hour_start.isoformat()), expected_per_hour(spec, hour_start)
    )


def hours(start: datetime, end: datetime) -> list[datetime]:
    """The hour starts covering ``[start, end)``."""
    first = floor_hour(start)
    result: list[datetime] = []
    current = first
    while current < end:
        result.append(current)
        current += HOUR
    return result
