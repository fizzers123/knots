"""Retention of the Bronze store (ADR 0019 section 3.4, LAYERS L4, LG7).

- **Partitions** are created 7 days ahead (:func:`ensure_partitions`, daily) through
  ``bronze_ensure_partitions``; the writer also asks for a missing day's partition.
- **Purge** (:func:`purge`) goes through ``bronze_purge`` (``SECURITY DEFINER``, the
  owner's): it copies the rows of linked signals of every whole UTC day before the cutoff
  into ``bronze_evidence``, kept as long as their work item, then detaches and drops those
  partitions. Canary (``testing``) rows of the days that stay go after 2 days. The cutoff
  is the database's ``now()`` minus ``VIBESOAR_BRONZE_RETENTION_DAYS`` unless an explicit
  ``before`` is passed; the function refuses less than 1 day (unlinked) and 2 days
  (canary).
- One ``bronze.purged`` audit event per source and day, counts only.
- **Legal holds** (AN-024, ADR 0029 IR7; migration 0053): ``bronze_purge`` copies every
  row a hold holds (``bronze_row`` objects of a hold that is not released) into
  ``bronze_evidence`` with its held ticket before the row's day is dropped, linked or not,
  canary or not, and the canary delete never takes a held row. :func:`purge` logs how many
  rows are held (``held``), never which.

**The hold check of every other delete path** (:func:`held`, :func:`refuse_if_held`,
:func:`may_delete_tickets`): ``legal_hold_active(kind, id)`` in the caller's transaction.
A delete path asks first and skips or refuses (:class:`LegalHoldError`, code
``legal_hold``); the database's delete guards (migration 0053) refuse anyway, so a path
that forgot to ask fails instead of deleting. The seams that must call it:

- the insider retention sweep (``vibesoar.insider.retention``, AN-022): before it deletes
  a case's subject link and evidence copies, :func:`may_delete_tickets` with the cases due;
  a held case waits (``insider_subject_forget`` refuses a held case in the database too);
- the breach retention (ADR 0028; none yet): the same call with the breach tickets due.

Everything runs as ``app_rw`` in the caller's transaction.
"""

import re
from collections import Counter
from collections.abc import Iterable
from datetime import date, datetime
from typing import Final

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.layers import AUDIT_BRONZE_PURGED, BUILTIN_BACKEND, TESTING_RETENTION_DAYS
from vibesoar_contracts.legal_holds import LegalHoldObjectKind
from vibesoar_db.models import OutboxEvent
from vibesoar_layers.backend import PurgedDay, PurgeReport
from vibesoar_layers.bronze import AGGREGATE
from vibesoar_layers.settings import BronzeSettings

log = structlog.get_logger("vibesoar.layers")

PARTITIONS_AHEAD: Final = 7
_PARTITION = re.compile(r"^bronze_events_p(\d{4})(\d{2})(\d{2})$")

ENSURE_SQL: Final = text(
    "SELECT bronze_ensure_partitions((now() AT TIME ZONE 'UTC')::date, CAST(:days AS integer))"
)
PARTITIONS_SQL: Final = text(
    "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
    "WHERE i.inhparent = 'bronze_events'::regclass"
)
PURGE_SQL: Final = text(
    "SELECT source_id, day, purged, evidence, testing FROM bronze_purge("
    "coalesce(CAST(:before AS timestamptz), now() - make_interval(days => CAST(:days AS integer))),"
    " now() - make_interval(days => CAST(:testing_days AS integer)))"
)


HELD_SQL: Final = text(
    "SELECT i FROM unnest(CAST(:ids AS text[])) AS i WHERE legal_hold_active(:kind, i)"
)
HELD_ROWS_SQL: Final = text(
    "SELECT count(*) FROM legal_hold_objects o JOIN legal_holds h ON h.id = o.hold_id "
    "WHERE o.object_kind = 'bronze_row' AND h.status <> 'released'"
)
LEGAL_HOLD: Final = "legal_hold"
"""The refusal code of every delete path (ADR 0029 IR7)."""


class LegalHoldError(Exception):
    """A delete refused because a legal hold holds the objects. ``str()`` is safe to log:
    the kind and a count, never an id."""

    code = LEGAL_HOLD

    def __init__(self, kind: LegalHoldObjectKind, held_ids: frozenset[str]) -> None:
        self.kind = kind
        self.held_ids = held_ids
        super().__init__(f"{LEGAL_HOLD}: {len(held_ids)} {kind.value} held")


async def held(
    session: AsyncSession, kind: LegalHoldObjectKind, object_ids: Iterable[str]
) -> frozenset[str]:
    """The ids of ``object_ids`` a legal hold holds now (``legal_hold_active``)."""
    ids = sorted(set(object_ids))
    if not ids:
        return frozenset()
    rows = await session.scalars(HELD_SQL, {"ids": ids, "kind": kind.value})
    return frozenset(str(r) for r in rows)


async def refuse_if_held(
    session: AsyncSession, kind: LegalHoldObjectKind, object_ids: Iterable[str]
) -> None:
    """Raise :class:`LegalHoldError` when a hold holds any of ``object_ids``."""
    found = await held(session, kind, object_ids)
    if found:
        raise LegalHoldError(kind, found)


async def may_delete_tickets(session: AsyncSession, ticket_ids: Iterable[str]) -> tuple[str, ...]:
    """The tickets of ``ticket_ids`` that no hold holds, sorted: what a retention sweep
    (insider cases, breaches) may delete now. The held ones wait for their release."""
    ids = sorted(set(ticket_ids))
    found = await held(session, LegalHoldObjectKind.TICKET, ids)
    return tuple(t for t in ids if t not in found)


async def ensure_partitions(session: AsyncSession, *, ahead: int = PARTITIONS_AHEAD) -> int:
    """Create the missing partitions of today and ``ahead`` days (UTC); how many."""
    if not 0 <= ahead <= PARTITIONS_AHEAD:
        msg = f"partitions at most {PARTITIONS_AHEAD} days ahead"
        raise ValueError(msg)
    created = await session.scalar(ENSURE_SQL, {"days": ahead + 1})
    return int(created or 0)


async def partition_days(session: AsyncSession) -> frozenset[date]:
    """The UTC days that have a Bronze partition."""
    days: set[date] = set()
    for name in await session.scalars(PARTITIONS_SQL):
        match = _PARTITION.match(str(name))
        if match:
            days.add(date(int(match[1]), int(match[2]), int(match[3])))
    return frozenset(days)


async def purge(
    session: AsyncSession,
    *,
    before: datetime | None = None,
    settings: BronzeSettings | None = None,
) -> PurgeReport:
    """Drop the whole UTC days before the cutoff, with the evidence copy (see above)."""
    if before is not None and (before.tzinfo is None or before.utcoffset() is None):
        msg = "before must be timezone aware"
        raise ValueError(msg)
    settings = settings if settings is not None else BronzeSettings()
    result = await session.execute(
        PURGE_SQL,
        {
            "before": before,
            "days": settings.retention_days,
            "testing_days": TESTING_RETENTION_DAYS,
        },
    )
    purged: Counter[tuple[str, date]] = Counter()
    evidence: Counter[tuple[str, date]] = Counter()
    testing: Counter[tuple[str, date]] = Counter()
    for source_id, day, rows, kept, canary in result:
        key = (str(source_id), day)
        purged[key] += int(rows)
        evidence[key] += int(kept)
        testing[key] += int(canary)
    days = tuple(
        PurgedDay(
            source_id,
            day,
            purged[(source_id, day)],
            evidence[(source_id, day)],
            testing[(source_id, day)],
        )
        for source_id, day in sorted(purged.keys() | testing.keys())
    )
    for d in days:
        session.add(
            OutboxEvent(
                event_type=AUDIT_BRONZE_PURGED,
                aggregate_type=AGGREGATE,
                aggregate_id=f"{d.source_id}:{d.day.isoformat()}",
                actor_id=None,
                payload={
                    "sourceId": d.source_id,
                    "day": d.day.isoformat(),
                    "purged": d.purged,
                    "evidence": d.evidence,
                    "testing": d.testing,
                },
            )
        )
    report = PurgeReport(BUILTIN_BACKEND, days)
    kept = int(await session.scalar(HELD_ROWS_SQL) or 0)
    log.info(
        "bronze purged",
        days=len(days),
        held=kept,
        purged=report.purged,
        evidence=report.evidence,
        testing=report.testing,
    )
    return report
