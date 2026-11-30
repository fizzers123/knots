"""The Silver runtime (NB-036, ND10): record notebooks on the sealed items of reads KNOTS
already makes, committed to ``silver_records``.

**When.** Off by default (``VIBESOAR_SILVER_RECORDS_ENABLED``; NB-060 switches it). On, a
batch is

- **the sealed items of an intake tick** of a record source (``events`` or ``inventory``),
  handed over by the notebook connector after the tick (``connectors.notebooks``'s Silver
  hook), held in memory: the caller's poll never waits for Silver;
- **the sealed items of a scheduled ``inventory`` tick** (NB-034's Silver sink), read back
  from their seals.

Nothing new is fetched: no schedule by default, no new egress. A testing tick (a canary, a
scenario) and a shadow's copies are never a batch. **Canary items never become PROD's Silver**
(NB-037, ``canaries``): an item a canary run registered (LR-1) is left out of its batch
before the run; a look-alike without a registration stays, real, and is flagged.

**How.** :meth:`SilverRuntime.submit` queues the batch per source (at most
``queue_batches``; one more is dropped and counted) and returns at once; one task per
source runs its batches in order. A run is the source's PROD record notebook
(``catalog``) in a fresh sandboxed kernel (``runner``); a succeeded run is committed in one
system-scope transaction (``store``: the records, ``notify_silver_changed``, the rejected
items, the run's ``flow_runs`` row).

**Failures (NFR-12).** A failed run, a refused notebook or a failed commit writes nothing:
the source's Silver keeps its last state and only its freshness lags
(``knots_silver_last_success_timestamp_seconds``; ``silver_failing:<source>`` in
:meth:`SilverRuntime.readiness_warnings`, never unready). The batch is run again with a
backoff (``attempts`` in this process, ``retry_seconds`` doubling), then handed to the
durable queue (``tasks``: only the keys of the sealed items, the sealed set's hash as the
queueing lock), which reads it back from its seals; a seal without a payload is counted
(``knots_silver_items_unrecoverable_total``). A source without a PROD record notebook has
nothing to run (``no_notebook``); two run neither (``ambiguous``).

**The CTI read counts** (AN-050, ``cti_reads``). A ``taxii-cti`` batch is one read of a TAXII
collection: its commit writes the read's full ``cti.ingested`` in the same transaction. A
batch that ends failed (no durable queue, the queue down, a ``no_notebook`` source, or the
durable job's last attempt: :meth:`SilverRuntime.abandon`) writes it once with the last
attempt's counts so far and a ``silver_*`` code; a batch handed to the durable queue writes
nothing yet. Every record's id comes from the batch as it came (``read_key``), so a read
has one record at most.

**The shadow.** After a commit, a running shadow of the flow gets the same batch
(``shadow``). Logs carry sources, versions, counts and codes, never a value.
"""

import asyncio
import contextlib
import time
from collections import deque
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Final

import structlog
from sqlalchemy.exc import SQLAlchemyError

from vibesoar_connector_sdk.broker import current_run_marks
from vibesoar_contracts.cti import CTI_CONNECTOR
from vibesoar_contracts.flows import FlowRunStatus
from vibesoar_contracts.silver import INVENTORY_READS as INVENTORY_READS_DATASET
from vibesoar_contracts.silver import SOURCE_DATASETS
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.silver_records import metrics
from vibesoar_worker.silver_records.batch import JsonObject, Operation, SealedKey, SilverBatch
from vibesoar_worker.silver_records.canaries import without_canaries
from vibesoar_worker.silver_records.catalog import (
    RecordCatalog,
    RecordNotebook,
    Sessions,
    is_record_source,
)
from vibesoar_worker.silver_records.readback import keys_of_summary, load_batch
from vibesoar_worker.silver_records.runner import RecordRun, run_records
from vibesoar_worker.silver_records.settings import SilverSettings
from vibesoar_worker.silver_records.store import commit

if TYPE_CHECKING:
    from vibesoar_worker.capability_data.catalog import SilverSchedule
    from vibesoar_worker.kernels.tick import TickOutcome
    from vibesoar_worker.silver_records.shadow import SilverShadow

log = structlog.get_logger(__name__)

COMMITTED: Final = "committed"
NO_NOTEBOOK: Final = "no_notebook"
FAILED: Final = "failed"
WRITE_FAILED: Final = "write_failed"
QUEUED: Final = "queued"
DROPPED: Final = "dropped"
SKIPPED: Final = "skipped"
CANARY_CHECK_FAILED: Final = "canary_check_failed"
"""The canary registrations of a batch's look-alike items could not be read (NB-037): the
batch is tried again, never run with a canary item in it."""
SILVER_TIMED_OUT: Final = "silver_timed_out"
"""The ``cti.ingested`` code of a ``taxii-cti`` read whose last run ran past its time."""
SILVER_NO_NOTEBOOK: Final = "silver_no_notebook"
"""The ``cti.ingested`` code of a ``taxii-cti`` read whose source has no PROD notebook."""
DONE: Final = frozenset({COMMITTED, NO_NOTEBOOK, SKIPPED})
"""Outcomes after which a batch is finished (anything else is tried again)."""

Defer = Callable[[SilverBatch], Awaitable[None]]
"""Hands a batch that kept failing to the durable queue (``tasks.defer_batch``)."""
Sleep = Callable[[float], Awaitable[None]]


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass
class SourceStatus:
    last_success: datetime | None = None
    last_outcome: str | None = None
    failing: bool = False


def counts_empty_reads(source: str, operation: str) -> bool:
    """Whether an inventory read of ``source`` that delivered nothing is still a batch: only
    for a source whose datasets include ``silver.inventory_reads`` (NB-042: its Silver
    notebook records every read, empty ones too). Every other source submits nothing for an
    empty read, as before."""
    return operation == "inventory" and any(
        d.name == INVENTORY_READS_DATASET.name for d in SOURCE_DATASETS.get(source, ())
    )


@dataclass
class SilverRuntime:
    sessions: Sessions
    catalog: RecordCatalog
    settings: SilverSettings = field(default_factory=SilverSettings)
    sandbox: SandboxSettings = field(default_factory=SandboxSettings)
    defer: Defer | None = None
    shadow: "SilverShadow | None" = None
    now: Callable[[], datetime] = _utcnow
    sleep: Sleep = asyncio.sleep
    _queues: dict[str, deque[SilverBatch]] = field(default_factory=dict)
    _workers: dict[str, "asyncio.Task[None]"] = field(default_factory=dict)
    status: dict[str, SourceStatus] = field(default_factory=dict)
    _reads: set["asyncio.Task[None]"] = field(default_factory=set)
    _closed: bool = False
    _partial: dict[str, tuple[SilverBatch, RecordRun | None, str]] = field(default_factory=dict)
    """A failing ``taxii-cti`` batch's last attempt by its read key: the batch it ran on,
    the run (``None`` before one) and its code, until the batch commits or is given up."""

    def submit(self, batch: SilverBatch) -> bool:
        """Queue ``batch`` for its source; ``False`` when it was not taken (a testing tick,
        a closed runtime, a full queue: counted)."""
        if batch.testing or self._closed:
            metrics.BATCHES.labels(batch.source, SKIPPED).inc()
            return False
        queue = self._queues.setdefault(batch.source, deque())
        if len(queue) >= self.settings.queue_batches:
            metrics.BATCHES.labels(batch.source, DROPPED).inc()
            log.warning("silver.batch_dropped", source=batch.source, items=len(batch.items))
            return False
        queue.append(batch)
        worker = self._workers.get(batch.source)
        if worker is None or worker.done():
            self._workers[batch.source] = asyncio.create_task(
                self._drain(batch.source), name=f"silver:{batch.source}"
            )
        return True

    def after_tick(
        self,
        source: str,
        operation: Operation,
        observed_at: datetime,
        *,
        items: Sequence[JsonObject] = (),
        keys: Sequence[SealedKey] = (),
        unread: Sequence[SealedKey] = (),
        sealed_refused: tuple[tuple[str, int], ...] = (),
    ) -> None:
        """The post-tick hook of the notebook connector (``connectors.notebooks``): the
        sealed items an intake tick delivered (``items`` with their ``keys``; ``unread``:
        only the keys, of a tick another process ran), and the tick's seal-refused counts
        (``sealed_refused``, AN-050). Never raises, never waits: the caller's read never
        fails because of Silver."""
        if not is_record_source(source) or current_run_marks().testing:
            return
        try:
            if unread:
                task = asyncio.create_task(
                    self._read_back(source, operation, observed_at, list(unread), sealed_refused),
                    name=f"silver-read:{source}",
                )
                self._reads.add(task)
                task.add_done_callback(self._reads.discard)
                return
            if items or counts_empty_reads(source, operation):
                self.submit(
                    SilverBatch(
                        source,
                        operation,
                        observed_at,
                        tuple(items),
                        tuple(keys),
                        sealed_refused=sealed_refused,
                    )
                )
        except Exception as error:
            log.warning("silver.hook_failed", source=source, error=type(error).__name__)

    async def _read_back(
        self,
        source: str,
        operation: Operation,
        observed_at: datetime,
        keys: list[SealedKey],
        sealed_refused: tuple[tuple[str, int], ...] = (),
    ) -> None:
        try:
            batch = await load_batch(
                self.sessions, source, operation, observed_at, keys, sealed_refused=sealed_refused
            )
        except SQLAlchemyError as error:
            log.warning("silver.read_back_failed", source=source, error=type(error).__name__)
            metrics.UNRECOVERABLE.labels(source).inc(len(keys))
            return
        if batch.unrecoverable:
            metrics.UNRECOVERABLE.labels(source).inc(batch.unrecoverable)
        if batch.items or counts_empty_reads(source, operation):
            self.submit(batch)

    async def scheduled(self, schedule: "SilverSchedule", outcome: "TickOutcome") -> None:
        """NB-034's Silver sink: a scheduled ``inventory`` tick's sealed items, read back
        from their seals, become a batch of the source."""
        from vibesoar_worker.kernels.tick import TickStatus

        if outcome.status is not TickStatus.DONE:
            return
        keys = keys_of_summary(outcome.port)
        batch = await load_batch(self.sessions, schedule.source, "inventory", self.now(), keys)
        if batch.unrecoverable:
            metrics.UNRECOVERABLE.labels(batch.source).inc(batch.unrecoverable)
        if batch.items or counts_empty_reads(batch.source, "inventory"):
            self.submit(batch)

    async def _drain(self, source: str) -> None:
        """Handle the source's queued batches; one batch never stops the source's worker."""
        queue = self._queues[source]
        while queue:
            batch = queue.popleft()
            try:
                await self.handle(batch)
            except Exception as error:
                log.warning("silver.batch_crashed", source=source, error=type(error).__name__)

    async def drain(self) -> None:
        """Wait until every queued batch is handled (tests, shutdown)."""
        while self._reads:
            await asyncio.gather(*list(self._reads), return_exceptions=True)
        while any(not w.done() for w in self._workers.values()):
            await asyncio.gather(*self._workers.values(), return_exceptions=True)
        if self.shadow is not None:
            await self.shadow.drain()

    async def aclose(self) -> None:
        self._closed = True
        for worker in self._workers.values():
            worker.cancel()
        for worker in self._workers.values():
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await worker

    async def handle(self, batch: SilverBatch, *, durable: bool = False) -> str:
        """Run ``batch`` until it is done or ``attempts`` are spent; then hand it to the
        durable queue (once, from the live path). Returns the last outcome.

        When the queue is down the batch is lost, and counted. A queued batch's read is
        counted by the durable job. Without a durable queue the last attempt gives it up."""
        outcome = FAILED
        for attempt in range(self.settings.attempts):
            outcome = await self.run_once(batch)
            if outcome in DONE:
                return outcome
            if attempt + 1 < self.settings.attempts:
                await self.sleep(self.settings.retry_seconds * 2**attempt)
        if not durable and self.defer is not None:
            try:
                await self.defer(batch)
            except Exception as error:
                log.warning("silver.defer_failed", source=batch.source, error=type(error).__name__)
                metrics.BATCHES.labels(batch.source, "lost").inc()
                await self.abandon(batch)
                return outcome
            metrics.BATCHES.labels(batch.source, QUEUED).inc()
            self.forget(batch)
            return QUEUED
        if not durable:
            await self.abandon(batch)
        return outcome

    async def abandon(self, batch: SilverBatch, *, code: str | None = None) -> None:
        """``batch`` is given up (AN-050): a ``taxii-cti`` read's ``cti.ingested`` with its
        last attempt's counts so far and its code (``code``, else the last attempt's). The
        durable job calls it after its last attempt. Never raises."""
        found = self._partial.pop(batch.key, None)
        if batch.source != CTI_CONNECTOR:
            return
        from vibesoar_worker.cti_reads.reads import write_failed_batch

        ran_on, run, last = found if found is not None else (batch, None, _read_failure(FAILED))
        await write_failed_batch(
            self.sessions, ran_on, run, failed=code or last, read_key=batch.key
        )

    def forget(self, batch: SilverBatch) -> None:
        """Drop ``batch``'s last failed attempt: another attempt will count the read."""
        self._partial.pop(batch.key, None)

    def _attempt_failed(
        self,
        read_key: str,
        batch: SilverBatch,
        run: RecordRun | None,
        outcome: str,
        *,
        code: str | None = None,
    ) -> str:
        """A failed attempt; a ``taxii-cti`` batch keeps it (its counts so far and its
        ``cti.ingested`` code) until it commits or is given up."""
        if batch.source == CTI_CONNECTOR:
            self._partial[read_key] = (batch, run, code or _read_failure(outcome))
        return self._failed(batch, outcome)

    async def run_once(self, batch: SilverBatch) -> str:
        """One attempt on ``batch``. A batch of only canary items holds nothing of PROD's
        and is skipped. A ``taxii-cti`` read without a notebook still writes its one
        record, since nothing else will count it."""
        read_key = batch.key
        try:
            real = await without_canaries(self.sessions, batch, self.now())
        except SQLAlchemyError as error:
            log.warning(
                "silver.canary_check_failed", source=batch.source, error=type(error).__name__
            )
            return self._attempt_failed(read_key, batch, None, CANARY_CHECK_FAILED)
        if batch.items and not real.items:
            self._partial.pop(read_key, None)
            return self._done(batch, SKIPPED)
        batch = real
        found = await self.catalog.prod(batch.source)
        if found is None:
            self._partial.pop(read_key, None)
            if batch.source == CTI_CONNECTOR:
                from vibesoar_worker.cti_reads.reads import write_failed_batch

                await write_failed_batch(
                    self.sessions, batch, None, failed=SILVER_NO_NOTEBOOK, read_key=read_key
                )
            return self._done(batch, NO_NOTEBOOK)
        if isinstance(found, str):
            return self._attempt_failed(read_key, batch, None, f"refused:{found}"[:60])
        return await self._run(found, batch, read_key)

    async def _run(self, notebook: RecordNotebook, batch: SilverBatch, read_key: str) -> str:
        started = self.now()
        clock = time.monotonic()
        run = await run_records(
            notebook,
            batch,
            sandbox=self.sandbox,
            max_records=self.settings.max_records,
            configured=True,
        )
        for key, count in run.refused.items():
            dataset, _, code = key.partition(":")
            metrics.REFUSED.labels(batch.source, dataset, code).inc(count)
        if not run.succeeded:
            log.warning(
                "silver.run_failed",
                source=batch.source,
                notebook=notebook.notebook_id,
                version=notebook.version,
                status=run.status.value,
                summary=run.summary,
            )
            timed_out = run.status is FlowRunStatus.TIMED_OUT
            return self._attempt_failed(
                read_key, batch, run, FAILED, code=SILVER_TIMED_OUT if timed_out else None
            )
        try:
            async with self.sessions() as session, session.begin():
                committed = await commit(
                    session,
                    notebook,
                    batch,
                    run,
                    started_at=started,
                    ended_at=self.now(),
                    read_key=read_key,
                )
        except SQLAlchemyError as error:
            log.warning("silver.commit_failed", source=batch.source, error=type(error).__name__)
            return self._attempt_failed(read_key, batch, run, WRITE_FAILED)
        self._partial.pop(read_key, None)
        if committed.ingested is not None:
            from vibesoar_worker.cti_reads.record import observe

            observe(committed.ingested)
        report = committed.report
        for name, count in (
            ("inserted", report.inserted),
            ("updated", report.updated),
            ("kept", report.kept),
        ):
            if count:
                metrics.RECORDS.labels(batch.source, name).inc(count)
        for skip in run.skips:
            metrics.REJECTED.labels(batch.source, skip.reason).inc()
        log.info(
            "silver.committed",
            source=batch.source,
            notebook=notebook.notebook_id,
            version=notebook.version,
            items=len(batch.items),
            inserted=report.inserted,
            updated=report.updated,
            kept=report.kept,
            rejected=committed.rejected,
            seconds=round(time.monotonic() - clock, 3),
        )
        status = self.status.setdefault(batch.source, SourceStatus())
        status.last_success, status.failing = self.now(), False
        metrics.LAST_SUCCESS.labels(batch.source).set(status.last_success.timestamp())
        if self.shadow is not None:
            await self.shadow.offer(notebook, batch, run)
        return self._done(batch, COMMITTED)

    def _done(self, batch: SilverBatch, outcome: str) -> str:
        metrics.BATCHES.labels(batch.source, outcome).inc()
        status = self.status.setdefault(batch.source, SourceStatus())
        status.last_outcome = outcome
        return outcome

    def _failed(self, batch: SilverBatch, outcome: str) -> str:
        metrics.BATCHES.labels(batch.source, outcome.partition(":")[0]).inc()
        status = self.status.setdefault(batch.source, SourceStatus())
        status.last_outcome, status.failing = outcome, True
        return outcome

    def readiness_warnings(self) -> list[str]:
        """``silver_failing:<source>`` for a source whose last batch failed; never unready:
        only that source's Silver freshness degrades."""
        return [f"silver_failing:{s}" for s, st in sorted(self.status.items()) if st.failing]


def _read_failure(outcome: str) -> str:
    """The ``cti.ingested`` code of a batch's failed attempt: ``silver_<outcome>``
    (``silver_failed``, ``silver_write_failed``, ``silver_canary_check_failed``,
    ``silver_refused``)."""
    return f"silver_{outcome.partition(':')[0]}"


_process: SilverRuntime | None = None


def current() -> SilverRuntime | None:
    return _process


def install(runtime: SilverRuntime | None) -> SilverRuntime | None:
    global _process
    previous, _process = _process, runtime
    return previous


__all__ = [
    "COMMITTED",
    "DONE",
    "FAILED",
    "NO_NOTEBOOK",
    "QUEUED",
    "WRITE_FAILED",
    "Defer",
    "SilverRuntime",
    "SourceStatus",
    "current",
    "install",
]
