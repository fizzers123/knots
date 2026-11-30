"""Replay of Bronze: recorded shadow runs (LAYERS L8, ADR 0019 section 3.7, LG9, LY-020).

A **recorded shadow run** is a shadow run (``shadow.py``) whose batches come from Bronze
instead of the next live PROD polls. ``startFlowShadowRun`` with ``recorded: {from, to}``
inserts a ``running`` row with ``recorded`` and its window, audits ``flow.replay_started``
and queues :data:`REPLAY_TASK`; :func:`replay_shadow` then:

- **reads** the window's batches through the layer backend's ``read_batches`` (the
  built-in backend now, :func:`backend_for`; an external backend later), at most the run's
  ``batches_planned`` (50 at most), oldest first. Every row is re-hashed and every sealed
  hour it falls in is checked against its seal **before the first batch is returned**
  (LG5). A difference stops the replay: ``bronze.integrity_failed`` (source, hour, check)
  and ``flow.replay_finished`` with ``bronze_integrity`` are audited, the run fails with
  ``bronze_integrity`` and no counts, and nothing was run;
- **rebuilds** each batch as the connector events PROD got (:func:`event_of`: the
  transport id, kind, time, entity ids and the canonical payload). A row whose payload
  the byte budget dropped cannot be replayed and is left out, counted;
- **runs both versions** on each batch in the flow sandbox: the PROD version as the
  reference (stored signals cannot serve, the intake has cleaned them) and the candidate,
  each with PROD's parameters, **no lookups**, the candidate at the PROD version's
  classification cap, neither recorded in ``flow_runs``. The same PROD-expense rules as
  the live tap apply (``shadow.pressure``, ``shadow.candidate_limits``): a run starts only
  while PROD has room, and waits for it at most ``run_timeout_seconds``;
- **compares** record by record (``shadow.snapshot``, ``shadow.compare``), adds the batch to
  the row (``shadow.record_batch``) and drops both outputs. Nothing reaches the signal
  store, an entity, a work item or a log;
- **ends** the run: ``completed`` once every read batch is compared (fewer than planned
  when the window holds fewer), its counts published once and coarse as for every shadow
  run (LR-2); ``failed`` when a run fails, times out, the candidate leaves TEST, PROD
  changes version, PROD stays busy, or the window holds no replayable batch. One
  ``flow.replay_finished`` audit record names the window, the outcome and the counts of
  what was **read** (batches, items, items without payload), never the comparison's exact
  counts, which only the coarse published totals show.

The reading is shared with reprocessing (``reprocess.py``): :func:`read_window` pages over
``read_batches``, each page read in its own transaction and checked before it is used.
"""

import asyncio
import json
import uuid
from collections.abc import AsyncIterator, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

import structlog
from knots.notebook import Notebook, NotebookError
from pydantic import Field, JsonValue, ValidationError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.content_tests import MAX_SUMMARY, ShadowRunStatus
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.flows import FlowRunStatus, FlowStage, RunEnvironment
from vibesoar_contracts.ids import Uuid
from vibesoar_contracts.layers import AUDIT_REPLAY_FINISHED
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers.backend import BronzeBatch, BronzeRow, LayerBackend, Window
from vibesoar_layers.bronze import MAX_READ_BATCHES, BronzeIntegrityError, record_integrity_failure
from vibesoar_layers.builtin import BuiltinBackend
from vibesoar_layers.ceilings import recorded
from vibesoar_worker.app import app
from vibesoar_worker.flows import runtime, store
from vibesoar_worker.flows.records import JsonObject
from vibesoar_worker.flows.runner import FlowFilesError, FlowRunner, RunOutcome
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.shadow import (
    ShadowSettings,
    candidate_limits,
    compare,
    forget,
    pressure,
    publish,
    record_batch,
    snapshot,
    still_valid,
)
from vibesoar_worker.flows.store import VersionRef

log = structlog.get_logger("vibesoar.flows.replay")

REPLAY_TASK: Final = "vibesoar.flows.replay"
QUEUE: Final = "flows"
VERSION_AGGREGATE: Final = "flow_version"
SOURCE_STAGES: Final = frozenset({FlowStage.INGEST, FlowStage.NORMALISE})
"""The stages whose batches are Bronze items: a source's Silver flow."""
INTEGRITY: Final = BronzeIntegrityError.code
ROOM_POLL_SECONDS: Final = 0.5

Clock = Callable[[], datetime]


def _utcnow() -> datetime:
    return datetime.now(UTC)


def backend_for(sessions: async_sessionmaker[AsyncSession]) -> LayerBackend:
    """The backend replay and reprocessing read from. Always the built-in store in v1: an
    external backend only adds a copy (LG3) and reads through the same protocol once it
    is activated (LY-022)."""
    return BuiltinBackend(sessions)


def replayable(ref: VersionRef) -> bool:
    """A source's Silver flow whose source Bronze records (not ``portal``)."""
    return ref.stage in SOURCE_STAGES and ref.source_id is not None and recorded(ref.source_id)


async def read_window(
    backend: LayerBackend, source: str, window: Window, *, max_batches: int | None = None
) -> AsyncIterator[BronzeBatch]:
    """The batches of ``source`` received in ``window``, oldest first, at most
    ``max_batches`` (all of them when ``None``). Each page of up to ``MAX_READ_BATCHES``
    batches is read and checked (hashes, seals) in its own transaction, completely,
    before any of its batches is yielded; a difference raises
    :class:`BronzeIntegrityError`. Batches are keyed by ``received_at``, so the next page
    starts just after the last one."""
    start, left = window.start, max_batches
    while start < window.end and (left is None or left > 0):
        limit = MAX_READ_BATCHES if left is None else min(left, MAX_READ_BATCHES)
        page = [b async for b in backend.read_batches(source, Window(start, window.end), limit)]
        for batch in page:
            yield batch
        if len(page) < limit:
            return
        if left is not None:
            left -= len(page)
        start = page[-1].received_at + timedelta(microseconds=1)


def event_of(row: BronzeRow) -> ConnectorEvent | None:
    """The connector event PROD got, from its Bronze row; ``None`` when the payload was
    dropped (byte budget) or the row no longer makes a valid event."""
    if row.payload is None:
        return None
    try:
        payload = json.loads(row.payload)
        if not isinstance(payload, dict):
            return None
        return ConnectorEvent(
            id=row.transport_id,
            kind=row.event_kind,
            occurred_at=row.occurred_at,
            entity_ids=list(row.entity_ids),
            payload=payload,
        )
    except (ValueError, ValidationError):
        return None


@dataclass(frozen=True)
class Rebuilt:
    events: list[ConnectorEvent]
    received: dict[str, datetime]
    """``received_at`` per transport id: when the intake first received the item."""
    without_payload: int = 0
    invalid: int = 0


def events_of(rows: Sequence[BronzeRow]) -> Rebuilt:
    """The connector events of ``rows``; ``read_batches`` returns an id once, so a repeated
    id is never expected and is skipped."""
    events: list[ConnectorEvent] = []
    received: dict[str, datetime] = {}
    without = invalid = 0
    for row in rows:
        if row.payload is None:
            without += 1
            continue
        event = event_of(row)
        if event is None:
            invalid += 1
            continue
        if event.id in received:
            continue
        events.append(event)
        received[event.id] = row.received_at
    return Rebuilt(events, received, without, invalid)


class ReplayFailed(Exception):  # noqa: N818 - the run's outcome
    """The replay ends ``failed`` with ``summary``: codes and classes, never values."""

    def __init__(self, summary: str) -> None:
        super().__init__(summary)
        self.summary = summary


@dataclass
class ReplayStats:
    """What a replay read: counts only."""

    batches_read: int = 0
    items_replayed: int = 0
    without_payload: int = 0
    invalid: int = 0
    empty_batches: int = 0


@dataclass(frozen=True)
class RecordedRun:
    run_id: uuid.UUID
    candidate: VersionRef
    prod: VersionRef
    window: Window
    planned: int


_SEMAPHORES: dict[int, asyncio.Semaphore] = {}


def _semaphore() -> asyncio.Semaphore:
    """One replayed batch at a time per event loop, like the live tap."""
    loop = id(asyncio.get_running_loop())
    found = _SEMAPHORES.get(loop)
    if found is None:
        found = _SEMAPHORES[loop] = asyncio.Semaphore(1)
    return found


async def _load(session: AsyncSession, run_id: uuid.UUID) -> RecordedRun | str | None:
    """The run to replay, why it cannot run (a failure summary), or ``None`` when there is
    nothing to do (not a running recorded run: done already, or never one)."""
    row = await session.get(db.ShadowRun, run_id)
    if (
        row is None
        or not row.recorded
        or row.status is not ShadowRunStatus.RUNNING
        or row.window_from is None
        or row.window_to is None
    ):
        return None
    problem = await still_valid(session, row)
    if problem is not None:
        return problem
    candidate = await store.version(session, row.flow_id, row.candidate_version)
    prod = await store.version(session, row.flow_id, row.prod_version)
    if candidate is None or prod is None:
        return "VersionMissing"
    if not replayable(prod):
        return "NotRecorded"
    return RecordedRun(
        run_id=row.id,
        candidate=candidate,
        prod=prod,
        window=Window(row.window_from, row.window_to),
        planned=row.batches_planned,
    )


async def prod_cap(runner: FlowRunner, prod: VersionRef) -> Classification:
    """The PROD version's classification cap: the candidate's ceiling (LR-2)."""
    try:
        notebook, _ = await runner.files(prod)
        return Classification(Notebook.parse(notebook).max_classification())
    except (FlowFilesError, NotebookError, ValueError):
        raise ReplayFailed("ReferenceUnavailable") from None


async def _wait_for_room(settings: ShadowSettings) -> None:
    """PROD comes first: wait while it is busy, at most ``run_timeout_seconds``."""
    deadline = asyncio.get_running_loop().time() + settings.run_timeout_seconds
    while True:
        busy = pressure(settings)
        if busy is None:
            return
        if asyncio.get_running_loop().time() >= deadline:
            raise ReplayFailed(f"ShadowDropped: {busy}")
        await asyncio.sleep(ROOM_POLL_SECONDS)


async def _run(
    runner: FlowRunner,
    ref: VersionRef,
    items: list[JsonObject],
    limits: SandboxSettings,
    settings: ShadowSettings,
    *,
    cap: Classification | None,
) -> RunOutcome:
    """Run ``ref`` on ``items`` unrecorded and without lookups (LG9, LR-2). The normaliser
    is imported here because it imports the intake."""
    from vibesoar_worker.flows.normaliser import directory_parameters

    try:
        async with asyncio.timeout(settings.run_timeout_seconds):
            return await runner.run(
                ref,
                RunEnvironment.PROD,
                items,
                parameters=directory_parameters(),
                lookups=None,
                record=False,
                cap=cap,
                sandbox=limits,
            )
    except TimeoutError:
        raise ReplayFailed("Timeout") from None


async def _compare_batch(
    runner: FlowRunner,
    run: RecordedRun,
    batch: BronzeBatch,
    cap: Classification,
    settings: ShadowSettings,
    stats: ReplayStats,
) -> ShadowRunStatus | None:
    """Replay one batch on PROD and the candidate and compare them. A failed candidate is
    reported by its status only: the exception, cell and line are the candidate's (LR-2)."""
    rebuilt = events_of(batch.rows)
    stats.batches_read += 1
    stats.without_payload += rebuilt.without_payload
    stats.invalid += rebuilt.invalid
    if not rebuilt.events:
        stats.empty_batches += 1
        return ShadowRunStatus.RUNNING
    items: list[JsonObject] = [e.model_dump(mode="json", by_alias=True) for e in rebuilt.events]
    ids = [e.id for e in rebuilt.events]
    async with _semaphore():
        await _wait_for_room(settings)
        limits = candidate_limits(runner, settings)
        reference = await _run(runner, run.prod, items, limits, settings, cap=None)
        if reference.record.status is not FlowRunStatus.SUCCEEDED:
            raise ReplayFailed(f"ReferenceFailed: {reference.record.status.value}")
        outcome = await _run(runner, run.candidate, items, limits, settings, cap=cap)
        if outcome.record.status is not FlowRunStatus.SUCCEEDED:
            raise ReplayFailed(f"CandidateFailed: {outcome.record.status.value}")
    diff = compare(snapshot(reference.sink, ids), snapshot(outcome.sink, ids))
    stats.items_replayed += len(items)
    return await record_batch(runner.sessions, run.run_id, diff, _utcnow())


async def _close(
    sessions: async_sessionmaker[AsyncSession],
    run_id: uuid.UUID,
    stats: ReplayStats,
    failure: str | None,
    integrity: BronzeIntegrityError | None,
    now: datetime,
) -> ShadowRunStatus | None:
    """End the run (unless a batch already ended it) and audit ``flow.replay_finished``,
    with ``bronze.integrity_failed`` first when the read found a difference."""
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        if integrity is not None:
            record_integrity_failure(session, integrity.source_id, integrity.hour, integrity.check)
        row = await session.get(db.ShadowRun, run_id, with_for_update=True)
        if row is None:
            return None
        if row.status is ShadowRunStatus.RUNNING:
            ended = max(now, row.started_at)
            if failure is None and row.batches >= 1:
                row.status, row.ended_at = ShadowRunStatus.COMPLETED, ended
                publish(row)
            else:
                row.status, row.ended_at = ShadowRunStatus.FAILED, ended
                row.error_summary = (failure or "NoRecordedBatches")[:MAX_SUMMARY]
                forget(row)
        payload: dict[str, JsonValue] = {
            "shadowRunId": str(row.id),
            "flowId": row.flow_id,
            "candidateVersion": row.candidate_version,
            "prodVersion": row.prod_version,
            "windowFrom": row.window_from.isoformat() if row.window_from else None,
            "windowTo": row.window_to.isoformat() if row.window_to else None,
            "status": row.status.value,
            "batchesPlanned": row.batches_planned,
            "batchesRead": stats.batches_read,
            "batchesCompared": row.batches,
            "itemsReplayed": stats.items_replayed,
            "itemsWithoutPayload": stats.without_payload,
            "itemsInvalid": stats.invalid,
            "errorSummary": row.error_summary,
        }
        session.add(
            db.OutboxEvent(
                event_type=AUDIT_REPLAY_FINISHED,
                aggregate_type=VERSION_AGGREGATE,
                aggregate_id=f"{row.flow_id}:{row.candidate_version}",
                actor_id=None,
                payload=payload,
            )
        )
        status = row.status
    log.info(
        "recorded shadow run ended",
        shadow_run=str(run_id),
        status=status.value,
        batches_read=stats.batches_read,
        error=failure,
    )
    return status


async def replay_shadow(
    runner: FlowRunner,
    run_id: uuid.UUID,
    *,
    backend: LayerBackend | None = None,
    settings: ShadowSettings | None = None,
    now: Clock = _utcnow,
) -> ShadowRunStatus | None:
    """Replay one recorded shadow run (see the module docstring). Returns its status when
    it ended, or ``None`` when there was nothing to do (not a running recorded run).

    ``replayable()`` has checked the PROD version's source; the check here is for the type
    checker. A broken replay fails that run only."""
    config = settings if settings is not None else ShadowSettings()
    source = backend if backend is not None else backend_for(runner.sessions)
    async with runner.sessions() as session, session.begin():
        loaded = await _load(session, run_id)
    if loaded is None:
        return None
    stats = ReplayStats()
    failure: str | None = None
    integrity: BronzeIntegrityError | None = None
    try:
        if isinstance(loaded, str):
            raise ReplayFailed(loaded)
        source_id = loaded.prod.source_id
        if source_id is None:
            raise ReplayFailed("NotRecorded")
        batches = [
            b
            async for b in read_window(source, source_id, loaded.window, max_batches=loaded.planned)
        ]
        if not batches:
            raise ReplayFailed("NoRecordedBatches")
        cap = await prod_cap(runner, loaded.prod)
        for batch in batches:
            status = await _compare_batch(runner, loaded, batch, cap, config, stats)
            if status is not ShadowRunStatus.RUNNING:
                break
    except BronzeIntegrityError as error:
        integrity, failure = error, INTEGRITY
    except ReplayFailed as error:
        failure = error.summary
    except Exception as error:
        log.warning("recorded shadow run failed", error=type(error).__name__)
        failure = f"ReplayError: {type(error).__name__}"
    return await _close(runner.sessions, run_id, stats, failure, integrity, now())


class ReplayJob(ContractModel):
    shadow_run_id: Uuid = Field(description="The recorded ``running`` shadow run.")


@app.task(name=REPLAY_TASK, queue=QUEUE)
async def replay(shadow_run_id: str) -> None:
    """Queued by ``startFlowShadowRun`` with a ``recorded`` window, once per run."""
    try:
        job = ReplayJob.model_validate({"shadow_run_id": shadow_run_id})
    except ValidationError:
        log.warning("replay job rejected")
        return
    await replay_shadow(await runtime.get_runner(), uuid.UUID(job.shadow_run_id))
