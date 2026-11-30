"""Reprocessing: Bronze items the PROD version rejected, sent through the intake again
(LAYERS L9, ADR 0019 section 3.7, LG10, LY-020).

A ``platform_admin`` requests it with a justification (``requestFlowReprocess``, BD-001),
a ``soc_lead`` who is not the requester approves it (``approveReprocessRun``), and the
approval queues ``vibesoar.flows.reprocess`` (``flows/tasks.py``), which runs
:func:`execute`:

- **Claim.** ``approved`` becomes ``running`` in one conditional update: a run executes at
  most once, a second job for it (a retry, a duplicate) does nothing.
- **Re-check.** PROD still runs the version the request named (enabled, the source's only
  PROD flow), and the window still lies within the retention of unlinked items. Otherwise
  the run fails with ``prod_changed`` or ``window_outside_retention`` and nothing is read.
- **Read.** The window's batches through the layer backend (``replay.read_window``), every
  row re-hashed and checked against its hour's seal, page by page, before it is used. Only
  rows with outcome ``rejected`` decided **by this flow** (``step: flow``) are selected;
  rows the intake's own checks rejected, other outcomes, canary rows and rows outside the
  window are never touched. A row whose payload the byte budget dropped cannot be
  reprocessed (counted in the audit record, not selected).
- **Ingest.** The selected items, in chunks of the intake's ``max_batch``, go to
  ``SignalIntake.ingest(..., reprocessed=True, approved_flow=(flow, version))`` with the
  time each was first received: the approved PROD version decides them, the intake's
  checks apply unchanged, new signals are stored with origins marked ``reprocessed``
  (late) and correlated by the normal rules. **Every chunk** must be decided by the
  approved version: if PROD changes during the run (the flow disabled or rolled back, so
  the built-in normaliser would decide; another version promoted), the intake refuses
  that chunk before its transaction (``ProdChanged``) and the run fails with
  ``prod_changed``; the chunks before it stay stored and counted. Nothing is written to
  Bronze again, no cursor moves, and the hour counters keep their larger value
  (``CounterMode.MAX``), so a reprocess never counts an item twice.
- **No duplicates (LG10).** A signal's id derives from its source and transport id, so an
  item already stored (by the live intake after a re-read, or by an earlier reprocess of
  the same window) is a duplicate: a second reprocess stores nothing. A stored signal is
  never rewritten or deleted.
- **Counts** go to ``reprocess_runs`` after every chunk (they only grow); the run ends
  ``finished``, or ``failed`` with a code. A Bronze difference stops it with
  ``bronze_integrity`` and a ``bronze.integrity_failed`` audit record; the chunks before
  it were verified and stay stored.

Every step writes exactly one audit record carrying the justification and **no activity
entry**: there is no work item (BD-001). The end is ``flow.reprocess_finished`` (status,
counts, batches, the window).
"""

import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Final

import structlog
from pydantic import JsonValue
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.flows import IN_PROD_STATUSES
from vibesoar_contracts.layers import (
    AUDIT_REPROCESS_FINISHED,
    MAX_RETENTION_DAYS,
    MIN_RETENTION_DAYS,
    BronzeOutcome,
    BronzeStep,
    LayersRefusal,
    ReprocessStatus,
)
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.backend import BronzeRow, LayerBackend, Window
from vibesoar_layers.bronze import BronzeIntegrityError, record_integrity_failure
from vibesoar_layers.settings import load_settings
from vibesoar_worker.flows import store
from vibesoar_worker.flows.replay import (
    INTEGRITY,
    SOURCE_STAGES,
    backend_for,
    events_of,
    read_window,
    replayable,
)
from vibesoar_worker.signals.intake import ProdChanged, SignalIntake, SourceReport
from vibesoar_worker.signals.store import CounterMode

log = structlog.get_logger("vibesoar.flows.reprocess")

AGGREGATE: Final = "reprocess_run"
MAX_ERROR: Final = 500

Clock = Callable[[], datetime]


def _utcnow() -> datetime:
    return datetime.now(UTC)


class ReprocessFailed(Exception):  # noqa: N818 - the run's outcome
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class ReprocessCounts:
    """What a run did: counts only (``reprocess_runs``)."""

    items_selected: int = 0
    signals_stored: int = 0
    duplicates: int = 0
    rejected_again: int = 0
    ignored: int = 0
    batches: int = 0
    """Chunks handed to the intake."""
    bronze_batches: int = 0
    """Bronze batches read in the window."""
    without_payload: int = 0
    invalid: int = 0
    stored_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ClaimedRun:
    id: uuid.UUID
    flow_id: str
    flow_version: int
    window: Window
    justification: str


async def _claim(session: AsyncSession, run_id: uuid.UUID, now: datetime) -> ClaimedRun | None:
    """``approved`` → ``running``, once. ``None`` when the run is not ``approved``."""
    claimed = (
        await session.execute(
            update(db.ReprocessRun)
            .where(db.ReprocessRun.id == run_id, db.ReprocessRun.status == ReprocessStatus.APPROVED)
            .values(status=ReprocessStatus.RUNNING, started_at=now)
            .returning(
                db.ReprocessRun.flow_id,
                db.ReprocessRun.flow_version,
                db.ReprocessRun.window_from,
                db.ReprocessRun.window_to,
                db.ReprocessRun.justification,
            )
        )
    ).first()
    if claimed is None:
        return None
    flow_id, version, start, end, justification = claimed
    return ClaimedRun(run_id, flow_id, int(version), Window(start, end), justification)


async def _source(session: AsyncSession, run: ClaimedRun) -> str:
    """The flow's source, once PROD still runs the named version for it."""
    ref = await store.version(session, run.flow_id, run.flow_version)
    if ref is None or not replayable(ref) or ref.source_id is None:
        raise ReprocessFailed(LayersRefusal.PROD_CHANGED.value)
    active = [
        v
        for v in await store.prod_versions(session)
        if v.source_id == ref.source_id and v.stage in SOURCE_STAGES
    ]
    if [(v.flow_id, v.version) for v in active] != [(run.flow_id, run.flow_version)]:
        raise ReprocessFailed(LayersRefusal.PROD_CHANGED.value)
    if ref.status not in IN_PROD_STATUSES:
        raise ReprocessFailed(LayersRefusal.PROD_CHANGED.value)
    return ref.source_id


def _within_retention(window: Window, now: datetime, retention_days: int) -> bool:
    days = min(max(retention_days, MIN_RETENTION_DAYS), MAX_RETENTION_DAYS)
    return window.start >= now - timedelta(days=days) and window.end <= now


def selected(row: BronzeRow, flow_id: str) -> bool:
    """A row this flow rejected (L9): never one the intake's own checks rejected."""
    return (
        row.outcome is BronzeOutcome.REJECTED
        and row.step is BronzeStep.FLOW
        and row.flow_id == flow_id
        and not row.testing
    )


async def _save(
    sessions: async_sessionmaker[AsyncSession], run_id: uuid.UUID, counts: ReprocessCounts
) -> None:
    async with sessions() as session, session.begin():
        await session.execute(
            update(db.ReprocessRun)
            .where(db.ReprocessRun.id == run_id)
            .values(
                items_selected=counts.items_selected,
                signals_stored=counts.signals_stored,
                duplicates=counts.duplicates,
                rejected_again=counts.rejected_again,
                batches=counts.batches,
            )
        )


async def _ingest(
    intake: SignalIntake,
    run: ClaimedRun,
    source: str,
    events: list[ConnectorEvent],
    received: Mapping[str, datetime],
    counts: ReprocessCounts,
) -> None:
    """One chunk, decided by the approved version or not stored at all: if PROD changed
    since the start (the flow disabled, rolled back, another version promoted), the
    intake refuses the chunk before its transaction and the run fails ``prod_changed``."""
    try:
        report: SourceReport = await intake.ingest(
            source,
            events,
            received_at=lambda e: received[e.id],
            reprocessed=True,
            approved_flow=(run.flow_id, run.flow_version),
            counter_mode=CounterMode.MAX,
            record_metrics=False,
        )
    except ProdChanged:
        raise ReprocessFailed(LayersRefusal.PROD_CHANGED.value) from None
    counts.items_selected += len(events)
    counts.signals_stored += report.stored
    counts.duplicates += report.refetched + report.duplicates
    counts.rejected_again += report.rejected
    counts.ignored += report.ignored
    counts.batches += 1
    counts.stored_ids.extend(report.signal_ids)


async def _end(
    sessions: async_sessionmaker[AsyncSession],
    run: ClaimedRun,
    counts: ReprocessCounts,
    failure: str | None,
    integrity: BronzeIntegrityError | None,
    now: datetime,
) -> ReprocessStatus:
    status = ReprocessStatus.FAILED if failure is not None else ReprocessStatus.FINISHED
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        if integrity is not None:
            record_integrity_failure(session, integrity.source_id, integrity.hour, integrity.check)
        await session.execute(
            update(db.ReprocessRun)
            .where(db.ReprocessRun.id == run.id, db.ReprocessRun.status == ReprocessStatus.RUNNING)
            .values(
                status=status,
                ended_at=now,
                error_summary=None if failure is None else failure[:MAX_ERROR],
                items_selected=counts.items_selected,
                signals_stored=counts.signals_stored,
                duplicates=counts.duplicates,
                rejected_again=counts.rejected_again,
                batches=counts.batches,
            )
        )
        payload: dict[str, JsonValue] = {
            "reprocessRunId": str(run.id),
            "flowId": run.flow_id,
            "flowVersion": run.flow_version,
            "windowFrom": run.window.start.isoformat(),
            "windowTo": run.window.end.isoformat(),
            "justification": run.justification,
            "status": status.value,
            "errorSummary": failure,
            "itemsSelected": counts.items_selected,
            "signalsStored": counts.signals_stored,
            "duplicates": counts.duplicates,
            "rejectedAgain": counts.rejected_again,
            "ignored": counts.ignored,
            "batches": counts.batches,
            "bronzeBatchesRead": counts.bronze_batches,
            "itemsWithoutPayload": counts.without_payload,
            "itemsInvalid": counts.invalid,
        }
        session.add(
            db.OutboxEvent(
                event_type=AUDIT_REPROCESS_FINISHED,
                aggregate_type=AGGREGATE,
                aggregate_id=str(run.id),
                actor_id=None,
                payload=payload,
            )
        )
    log.info(
        "reprocess run ended",
        reprocess_run=str(run.id),
        flow=run.flow_id,
        status=status.value,
        stored=counts.signals_stored,
        duplicates=counts.duplicates,
        error=failure,
    )
    return status


async def execute(
    sessions: async_sessionmaker[AsyncSession],
    intake: SignalIntake,
    run_id: uuid.UUID,
    *,
    backend: LayerBackend | None = None,
    retention_days: int | None = None,
    now: Clock = _utcnow,
) -> ReprocessStatus | None:
    """Run one approved reprocess request (module docstring). Returns its final status, or
    ``None`` when it was not ``approved`` (already claimed, rejected, never approved).

    A broken run fails only that run."""
    retention = retention_days if retention_days is not None else load_settings().retention_days
    reader = backend if backend is not None else backend_for(sessions)
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        run = await _claim(session, run_id, now())
    if run is None:
        return None
    counts = ReprocessCounts()
    failure: str | None = None
    integrity: BronzeIntegrityError | None = None
    try:
        async with sessions() as session, session.begin():
            await apply_system_scope(session)
            source = await _source(session, run)
        if not _within_retention(run.window, now(), retention):
            raise ReprocessFailed(LayersRefusal.WINDOW_OUTSIDE_RETENTION.value)
        chunk = max(1, intake.settings.max_batch)
        events: list[ConnectorEvent] = []
        received: dict[str, datetime] = {}
        async for batch in read_window(reader, source, run.window):
            counts.bronze_batches += 1
            rebuilt = events_of([r for r in batch.rows if selected(r, run.flow_id)])
            counts.without_payload += rebuilt.without_payload
            counts.invalid += rebuilt.invalid
            for event in rebuilt.events:
                if event.id in received:
                    continue
                events.append(event)
                received[event.id] = rebuilt.received[event.id]
                if len(events) >= chunk:
                    await _ingest(intake, run, source, events, received, counts)
                    await _save(sessions, run.id, counts)
                    events, received = [], {}
        if events:
            await _ingest(intake, run, source, events, received, counts)
    except BronzeIntegrityError as error:
        integrity, failure = error, INTEGRITY
    except ReprocessFailed as error:
        failure = error.code
    except Exception as error:
        log.warning("reprocess run failed", reprocess_run=str(run.id), error=type(error).__name__)
        failure = f"ReprocessError: {type(error).__name__}"
    return await _end(sessions, run, counts, failure, integrity, now())
