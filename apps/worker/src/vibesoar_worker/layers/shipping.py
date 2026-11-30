"""Shipping and reconciliation to the active external backend (ADR 0019 section 6.2).

Both do **nothing for builtin**: without a loaded external backend there is no copy.

:func:`ship_once` (``vibesoar.layers.ship``, every minute, one job at a time):

1. per source, the oldest unshipped rows (``shipped_at IS NULL``) at or below the
   backend's cap, at most ``VIBESOAR_LAYERS_SHIP_BATCH_ROWS`` (rows above the cap are
   never shipped, so they never wait in the spool: ``cid`` stays home, LG8). A row the
   broker sealed (ADR 0021 ND3) takes its outcome from ``bronze_outcomes``
   (:func:`vibesoar_layers.export.export_state`, NB-026): an ``intake`` seal without one
   yet **waits**, and its source ships up to it and no further this run (a backend's file
   is a contiguous run of the spool, so a row passed over could never follow); ``request``
   and ``shadow`` seals, transport rejects and seals never decided by their deadline are
   not part of the copy and never leave, like rows above the cap;
2. every row is re-hashed first (LG5); a row whose payload no longer has its hash is never
   shipped: it is counted (``knots_layers_ship_integrity_skipped_total``) and logged by
   source and hour. The audit record of the failure comes from the reads and from
   ``vs-layers verify`` (one per hour), not from every ship run;
3. ``backend.ship(rows)`` outside any transaction (the adapter is idempotent by source,
   first id, last id and hash, so a retry after a crash ships nothing twice);
4. after success only, ``shipped_at`` is set and ``bronze_counters.shipped`` counted.

A failure is logged with its type, counted (``knots_layers_ship_failures_total``) and
retried on the next run; the rows stay in the spool. The intake never sees any of it.

:func:`reconcile_once` (``vibesoar.layers.reconcile``, hourly): for the hour before last,
every sealed source the backend may hold (its ceiling at or below the cap) is compared
with the backend's count and root hash. A difference writes one
``layers.reconciliation_mismatch`` audit record (ids, counts, hashes) and counts
``knots_layers_reconciliation_mismatch_total``.
"""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

import structlog
from prometheus_client import Counter, Gauge
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import AUDIT_RECONCILIATION_MISMATCH
from vibesoar_db.models import (
    BronzeCounter,
    BronzeEvent,
    BronzeItemOutcome,
    BronzeSeal,
    OutboxEvent,
)
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.backend import BronzeRow
from vibesoar_layers.bronze import hour_of, recorded_outcome, row_check
from vibesoar_layers.ceilings import ceiling
from vibesoar_layers.export import (
    OUTCOME_OF_ITEM,
    ExportState,
    allowed,
    export_state,
    leaves,
    with_outcome,
)
from vibesoar_policy.classification import rank
from vibesoar_worker.layers.loader import LoadState

log = structlog.get_logger("vibesoar.layers")

Sessions = async_sessionmaker[AsyncSession]
AGGREGATE: Final = "layer_backend"
RECONCILE_LAG: Final = timedelta(hours=2)
"""The hour before last: sealed at minute 7 of the last hour (``vibesoar.layers.seal``)."""

SHIPPED = Counter("knots_layers_shipped_rows_total", "Bronze rows shipped", ["backend"])
FAILURES = Counter(
    "knots_layers_ship_failures_total", "Ship calls that failed (retried)", ["backend"]
)
LAG = Gauge(
    "knots_layers_ship_lag_seconds",
    "Age of the oldest unshipped Bronze row at or below the cap",
    ["backend", "source"],
)
SKIPPED = Counter(
    "knots_layers_ship_integrity_skipped_total",
    "Unshipped rows whose payload no longer has its hash (never shipped)",
    ["backend"],
)
MISMATCHES = Counter(
    "knots_layers_reconciliation_mismatch_total",
    "Sealed hours whose backend count or hash differs from the seal",
    ["backend"],
)


class ShipSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_LAYERS_", env_file=".env", extra="ignore", frozen=True
    )

    ship_batch_rows: int = Field(default=5000, ge=1, le=50_000)


@dataclass(frozen=True, slots=True)
class ShipOutcome:
    backend_id: str | None = None
    rows: int = 0
    refused: int = 0
    failed: int = 0
    integrity: int = 0
    sources: int = 0
    waiting: int = 0
    """Sources whose run stopped at an ``intake`` seal still awaiting its outcome."""


def _levels(cap: Classification) -> list[Classification]:
    return [c for c in Classification if allowed(c, cap)]


def _row(event: BronzeEvent) -> BronzeRow:
    return BronzeRow(
        id=event.id,
        received_at=event.received_at.astimezone(UTC),
        source_id=event.source_id,
        event_kind=event.event_kind,
        occurred_at=event.occurred_at.astimezone(UTC),
        payload_bytes=event.payload_bytes,
        payload_sha256=event.payload_sha256,
        classification=event.classification,
        outcome=event.outcome,
        step=event.step,
        transport_id=event.transport_id,
        entity_ids=tuple(event.entity_ids),
        payload=event.payload,
        payload_dropped=event.payload_dropped,
        testing=event.testing,
        reason=event.reason,
        flow_id=event.flow_id,
        flow_version=event.flow_version,
        connector_version=event.connector_version,
        request_name=event.request_name,
    )


async def _spool(
    sessions: Sessions, levels: list[Classification], batch_rows: int, at: datetime
) -> tuple[dict[str, list[BronzeRow]], int, dict[str, datetime], int]:
    """The oldest unshipped rows per source, each with its outcome, up to the first seal
    still awaiting one; rows that fail their hash are left out. Also the oldest unshipped
    row per source that will ship (for the lag) and how many sources wait.

    A row that never ships (the twin of ``leaves(at)``) is never in the batch. The rows
    of a source are contiguous: nothing after a waiting row ships before it."""
    spool: dict[str, list[BronzeRow]] = {}
    oldest: dict[str, datetime] = {}
    integrity = waiting = 0
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        unshipped = [
            BronzeEvent.shipped_at.is_(None),
            BronzeEvent.classification.in_(levels),
            leaves(at),
        ]
        sources = list(
            await session.scalars(
                select(BronzeEvent.source_id)
                .outerjoin(BronzeItemOutcome, OUTCOME_OF_ITEM)
                .where(*unshipped)
                .group_by(BronzeEvent.source_id)
            )
        )
        for source in sorted(sources):
            found = await session.execute(
                select(BronzeEvent, BronzeItemOutcome)
                .outerjoin(BronzeItemOutcome, OUTCOME_OF_ITEM)
                .where(*unshipped, BronzeEvent.source_id == source)
                .order_by(BronzeEvent.received_at, BronzeEvent.id)
                .limit(batch_rows)
            )
            rows: list[BronzeRow] = []
            for event, outcome in found.all():
                row, decided = _row(event), recorded_outcome(outcome)
                state = export_state(row, decided, at)
                if state is ExportState.NEVER:
                    continue
                oldest.setdefault(source, row.received_at)
                if state is ExportState.WAITING:
                    waiting += 1
                    break
                check = row_check(event.payload, event.payload_bytes, event.payload_sha256)
                if check is None:
                    if decided is not None and row.outcome is None:
                        row = with_outcome(row, decided)
                    rows.append(row)
                    continue
                integrity += 1
                log.warning(
                    "layers ship skipped a row",
                    source=source,
                    hour=hour_of(event.received_at).isoformat(),
                    check=check.value,
                )
            if rows:
                spool[source] = rows
    return spool, integrity, oldest, waiting


MARK_SQL: Final = text(
    "UPDATE bronze_events e SET shipped_at = CAST(:at AS timestamptz) "
    "FROM unnest(CAST(:ids AS uuid[]), CAST(:received AS timestamptz[])) AS k(id, received_at) "
    "WHERE e.id = k.id AND e.received_at = k.received_at AND e.shipped_at IS NULL"
)
"""Driven by the keys, through each partition's id index: a row-value IN of
thousands of (received_at, id) pairs is compared against every row of every
partition (minutes for one ship run of a backlog, LY-031)."""
MARK_CHUNK: Final = 1000


async def _mark(sessions: Sessions, rows: list[BronzeRow], at: datetime) -> None:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        for start in range(0, len(rows), MARK_CHUNK):
            chunk = rows[start : start + MARK_CHUNK]
            await session.execute(
                MARK_SQL,
                {
                    "at": at,
                    "ids": [r.id for r in chunk],
                    "received": [r.received_at for r in chunk],
                },
            )
        per_hour: dict[tuple[str, datetime], int] = {}
        for r in rows:
            key = (r.source_id, hour_of(r.received_at))
            per_hour[key] = per_hour.get(key, 0) + 1
        for (source, hour), count in sorted(per_hour.items()):
            await session.execute(
                update(BronzeCounter)
                .where(BronzeCounter.source_id == source, BronzeCounter.hour == hour)
                .values(shipped=BronzeCounter.shipped + count)
            )


async def ship_once(
    sessions: Sessions,
    state: LoadState,
    *,
    now: datetime | None = None,
    settings: ShipSettings | None = None,
) -> ShipOutcome:
    """One ship run (see the module docstring); the adapter's failure never leaves this
    task."""
    backend, cap = state.backend, state.cap
    if backend is None or cap is None:
        return ShipOutcome()
    settings = settings if settings is not None else ShipSettings()
    at = now if now is not None else datetime.now(UTC)
    spool, integrity, oldest, waiting = await _spool(
        sessions, _levels(cap), settings.ship_batch_rows, at
    )
    if integrity:
        SKIPPED.labels(backend=backend.id).inc(integrity)
    for source, received in oldest.items():
        LAG.labels(backend=backend.id, source=source).set(max(0.0, (at - received).total_seconds()))
    shipped = refused = failed = 0
    for source, rows in spool.items():
        try:
            report = await backend.ship(rows)
        except Exception as error:
            failed += 1
            FAILURES.labels(backend=backend.id).inc()
            log.warning(
                "layers ship failed", backend=backend.id, source=source, error=type(error).__name__
            )
            continue
        await _mark(sessions, rows, at)
        shipped += len(rows)
        refused += report.refused
        SHIPPED.labels(backend=backend.id).inc(len(rows))
    outcome = ShipOutcome(
        backend_id=backend.id,
        rows=shipped,
        refused=refused,
        failed=failed,
        integrity=integrity,
        sources=len(spool),
        waiting=waiting,
    )
    if spool or integrity or waiting:
        log.info(
            "layers shipped",
            backend=backend.id,
            rows=shipped,
            refused=refused,
            failed=failed,
            integrity=integrity,
            sources=len(spool),
            waiting=waiting,
        )
    return outcome


@dataclass(frozen=True, slots=True)
class ReconcileOutcome:
    backend_id: str | None = None
    hour: datetime | None = None
    matched: int = 0
    mismatched: int = 0
    failed: int = 0


async def reconcile_once(
    sessions: Sessions, state: LoadState, *, now: datetime | None = None
) -> ReconcileOutcome:
    """Compare the hour before last with the backend (see the module docstring). A source
    above the cap was never shipped (LG8), so there is nothing to compare; an unreachable
    backend is retried the next hour."""
    backend, cap = state.backend, state.cap
    if backend is None or cap is None:
        return ReconcileOutcome()
    hour = hour_of(now if now is not None else datetime.now(UTC)) - RECONCILE_LAG
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        sources = sorted(
            await session.scalars(
                select(BronzeSeal.source_id).where(BronzeSeal.hour == hour).distinct()
            )
        )
    matched = mismatched = failed = 0
    for source in sources:
        if rank(ceiling(source)) > rank(cap):
            continue
        try:
            result = await backend.reconcile(source, hour)
        except Exception as error:
            failed += 1
            log.warning(
                "layers reconcile failed",
                backend=backend.id,
                source=source,
                error=type(error).__name__,
            )
            continue
        if result.matches:
            matched += 1
            continue
        mismatched += 1
        MISMATCHES.labels(backend=backend.id).inc()
        async with sessions() as session, session.begin():
            await apply_system_scope(session)
            session.add(
                OutboxEvent(
                    event_type=AUDIT_RECONCILIATION_MISMATCH,
                    aggregate_type=AGGREGATE,
                    aggregate_id=f"{backend.id}:{source}:{hour.isoformat()}",
                    actor_id=None,
                    payload={
                        "backendId": backend.id,
                        "sourceId": source,
                        "hour": hour.isoformat(),
                        "sealCount": result.seal_count,
                        "sealRootSha256": result.seal_root,
                        "backendCount": result.backend_count,
                        "backendRootSha256": result.backend_root,
                    },
                )
            )
        log.warning(
            "layers reconciliation mismatch",
            backend=backend.id,
            source=source,
            hour=hour.isoformat(),
            seal_count=result.seal_count,
            backend_count=result.backend_count,
        )
    return ReconcileOutcome(backend.id, hour, matched, mismatched, failed)


async def unshipped(sessions: Sessions, cap: Classification, *, now: datetime | None = None) -> int:
    """Rows waiting in the spool at or below ``cap`` that will ship (ready or awaiting their
    outcome; never the rows that never leave), for tests and the runbook."""
    at = now if now is not None else datetime.now(UTC)
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        count = await session.scalar(
            select(func.count())
            .select_from(BronzeEvent)
            .outerjoin(BronzeItemOutcome, OUTCOME_OF_ITEM)
            .where(
                BronzeEvent.shipped_at.is_(None),
                BronzeEvent.classification.in_(_levels(cap)),
                leaves(at),
            )
        )
    return int(count or 0)
