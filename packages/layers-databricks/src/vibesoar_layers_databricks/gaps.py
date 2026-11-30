"""Gaps: Bronze rows the local purge drops before they were shipped (ADR 0019 section 5.2).

While an external backend is down, its rows wait in the local store as the spool. A row
that the local purge then drops (its day is beyond the retention, or it is a canary row
older than 2 days) without having been shipped is a **gap**: the copy will never have it.
:func:`record_gaps` runs **in the purge's transaction, right before** ``bronze_purge``
(the worker's daily purge, and the conformance harness's ``purge_local``), so it sees
exactly the rows the purge is about to drop, with the same cutoff (the database's
``now()`` of that transaction minus the retention, or an explicit ``before``):

- counted: rows with ``shipped_at IS NULL`` at or below the backend's cap (rows above it
  are never shipped, so they are not missing from the copy, LG8) that leave
  (``vibesoar_layers.export.leaves``, NB-026: never a request or shadow seal, a transport
  reject, or a seal never decided by its deadline);
- not counted: rows of signals linked to a work item, which the purge keeps as evidence
  copies (``bronze_evidence``, not a gap: they are still here);
- per source and hour ``bronze_counters.gaps`` grows, per source and UTC day one
  ``layers.gap_recorded`` audit record (backend, source, day, count), and
  ``knots_layers_gaps_total{backend,source}``.

Counts, ids and days only (LG13).
"""

from collections import Counter
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Final

import structlog
from prometheus_client import Counter as Metric
from sqlalchemy import bindparam, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import AUDIT_GAP_RECORDED, TESTING_RETENTION_DAYS
from vibesoar_db.models import BronzeCounter, OutboxEvent
from vibesoar_layers.export import allowed

log = structlog.get_logger("vibesoar.layers.databricks")

AGGREGATE: Final = "layer_backend"

GAPS = Metric(
    "knots_layers_gaps_total",
    "Bronze rows purged locally before they were shipped to the external backend",
    ["backend", "source"],
)

GAPS_SQL: Final = text(
    """
WITH cutoff AS (
    SELECT coalesce(CAST(:before AS timestamptz),
                    now() - make_interval(days => CAST(:days AS integer))) AS before,
           now() - make_interval(days => CAST(:testing_days AS integer)) AS testing_before
)
SELECT b.source_id,
       date_trunc('hour', b.received_at AT TIME ZONE 'UTC') AS hour,
       count(*) AS gaps
FROM bronze_events b CROSS JOIN cutoff c
LEFT JOIN bronze_outcomes o ON o.received_at = b.received_at AND o.item_id = b.id
WHERE b.shipped_at IS NULL
  AND b.classification IN :levels
  -- NB-026 (vibesoar_layers.export.leaves): rows that never leave are not missing from the
  -- copy: request and shadow seals, transport rejects, seals never decided by their deadline.
  AND b.step NOT IN ('request', 'shadow')
  AND (b.outcome IS NOT NULL
       OR (b.step = 'intake' AND b.reason IS NULL
           AND o.decided_at <= date_trunc('day', b.received_at, 'UTC') + interval '25 hours'))
  AND (
        b.received_at < (date_trunc('day', c.before AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')
     OR (b.testing AND b.received_at < c.testing_before)
  )
  AND (b.testing OR NOT EXISTS (
        SELECT 1 FROM signals s WHERE s.id = b.id AND s.ticket_id IS NOT NULL
  ))
GROUP BY 1, 2
ORDER BY 1, 2
"""
).bindparams(bindparam("levels", expanding=True))


@dataclass(frozen=True, slots=True)
class GapDay:
    source_id: str
    day: date
    gaps: int


async def record_gaps(
    session: AsyncSession,
    *,
    backend_id: str,
    cap: Classification,
    retention_days: int,
    before: datetime | None = None,
) -> list[GapDay]:
    """Count the gaps of the purge that follows in this transaction (module docstring).
    The caller has set system scope (it reads Bronze and signals)."""
    if before is not None and (before.tzinfo is None or before.utcoffset() is None):
        msg = "before must be timezone aware"
        raise ValueError(msg)
    levels = [c.value for c in Classification if allowed(c, cap)]
    found = (
        await session.execute(
            GAPS_SQL,
            {
                "before": before,
                "days": retention_days,
                "testing_days": TESTING_RETENTION_DAYS,
                "levels": levels,
            },
        )
    ).all()
    per_day: Counter[tuple[str, date]] = Counter()
    for source_id, truncated_utc_wall_hour, count in found:
        moment = truncated_utc_wall_hour.replace(tzinfo=UTC)
        await session.execute(
            pg_insert(BronzeCounter)
            .values(source_id=source_id, hour=moment, gaps=int(count))
            .on_conflict_do_update(
                index_elements=[BronzeCounter.source_id, BronzeCounter.hour],
                set_={"gaps": BronzeCounter.gaps + int(count)},
            )
        )
        per_day[(str(source_id), moment.date())] += int(count)
    days = [GapDay(s, d, n) for (s, d), n in sorted(per_day.items())]
    for gap in days:
        GAPS.labels(backend=backend_id, source=gap.source_id).inc(gap.gaps)
        session.add(
            OutboxEvent(
                event_type=AUDIT_GAP_RECORDED,
                aggregate_type=AGGREGATE,
                aggregate_id=f"{backend_id}:{gap.source_id}:{gap.day.isoformat()}",
                actor_id=None,
                payload={
                    "backendId": backend_id,
                    "sourceId": gap.source_id,
                    "day": gap.day.isoformat(),
                    "gaps": gap.gaps,
                },
            )
        )
    if days:
        await session.flush()
        log.warning(
            "layers gaps recorded",
            backend=backend_id,
            sources=len({d.source_id for d in days}),
            gaps=sum(d.gaps for d in days),
        )
    return days
