"""Source flows as the signal intake's normalisers (``normalisers.register``).

For every source with a built-in Python normaliser, :func:`install` registers a
:class:`FlowNormaliser`. On each batch it asks which version PROD runs for that source:

- an **enabled flow with a promoted version** for the source: the batch runs through that
  version in the sandbox (``RunEnvironment.PROD``, recorded in ``flow_runs`` with counts
  only). Each item's outcome is what the flow reported through the SDK, validated
  (``RunSink``); an item the flow said nothing about is rejected (``normaliser_error``).
  If the run fails (sandbox unavailable, hash mismatch, timeout, an exception in the
  notebook), the intake's poll gets :class:`~vibesoar_worker.signals.intake.BatchHeld`
  (``normalise_or_hold``): nothing is stored, the cursor stays and the batch is read
  again (LR-7). Every other caller (``normalise``) gets every item rejected as
  ``normaliser_error``. PROD never falls back to code that was not promoted while a flow
  is active;
- **two enabled flows with a promoted version** for the same source (the API refuses
  that, LR-3; a database written by hand might not): neither runs, the batch is held
  (``AmbiguousFlows``) until one is disabled;
- **no such flow** (none promoted, or the flow is disabled): the built-in Python
  normaliser of KN-013, unchanged. It is the fallback only for that case.

The intake's ``Normaliser`` interface is synchronous, so the flow runs on a background
thread with its own event loop and database engine (:class:`SyncRuntime`) and the
intake's thread waits for it (see the README: contract change for an asynchronous
interface). Which version is active is cached for ``ACTIVE_CACHE_SECONDS``.

:meth:`FlowNormaliser.decide` returns the outcomes together with the flow version (and
run) that decided the batch, or none when the built-in normaliser did; the intake records
it in Bronze (LY-011). ``normalise`` and ``normalise_or_hold`` are ``decide`` without it.
A caller that records the origins itself (a reprocess run, LAYERS L9, which marks them
``reprocessed``) passes ``record_origins=False``.
"""

import asyncio
import contextlib
import threading
import time
from collections.abc import Awaitable, Callable, Sequence
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from typing import Final

import structlog
from pydantic import JsonValue

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.flows import FlowRunStatus, FlowStage, RunEnvironment
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.flows import store
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.runtime import default_runner
from vibesoar_worker.flows.store import VersionRef
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.intake import BatchHeld, DecidedBatch
from vibesoar_worker.signals.normalisers import Normaliser, Outcome, Status
from vibesoar_worker.signals.normalisers.base import directory

log = structlog.get_logger("vibesoar.flows")

ACTIVE_CACHE_SECONDS: Final = 10.0
SOURCE_STAGES: Final = (FlowStage.INGEST, FlowStage.NORMALISE)


class SyncRuntime:
    """A background event loop for flow runs requested from synchronous code. The
    runner (and its engine) is built on that loop, on first use."""

    def __init__(self, build: Callable[[], FlowRunner] = default_runner) -> None:
        self._build = build
        self._runner: FlowRunner | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._active: tuple[float, list[VersionRef]] | None = None

    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        with self._lock:
            if self._loop is None:
                loop = asyncio.new_event_loop()
                thread = threading.Thread(target=loop.run_forever, name="knots-flows", daemon=True)
                thread.start()
                self._loop, self._thread = loop, thread
            return self._loop

    def close(self, timeout: float = 10.0) -> None:
        """Stop the background loop, join its thread and close the loop (its selector and
        self-pipe are three descriptors). A later :meth:`call` starts a new loop."""
        with self._lock:
            loop, thread = self._loop, self._thread
            self._loop, self._thread, self._runner, self._active = None, None, None, None
        if loop is None:
            return

        async def drain() -> None:
            await loop.shutdown_asyncgens()
            await loop.shutdown_default_executor()

        with contextlib.suppress(Exception):
            asyncio.run_coroutine_threadsafe(drain(), loop).result(timeout)
        loop.call_soon_threadsafe(loop.stop)
        if thread is not None:
            thread.join(timeout)
        if thread is None or not thread.is_alive():
            loop.close()

    def call[T](self, work: Callable[[FlowRunner], Awaitable[T]], timeout: float) -> T:
        loop = self._ensure_loop()

        async def wrapped() -> T:
            if self._runner is None:
                self._runner = self._build()
            return await work(self._runner)

        future: Future[T] = asyncio.run_coroutine_threadsafe(wrapped(), loop)
        try:
            return future.result(timeout)
        except FutureTimeout:
            future.cancel()
            raise

    def active_versions(self) -> list[VersionRef]:
        cached = self._active
        if cached is not None and time.monotonic() - cached[0] < ACTIVE_CACHE_SECONDS:
            return cached[1]

        async def load(runner: FlowRunner) -> list[VersionRef]:
            async with runner.sessions() as session, session.begin():
                return await store.prod_versions(session)

        versions = self.call(load, 30.0)
        self._active = (time.monotonic(), versions)
        return versions

    def forget(self) -> None:
        """Drop the cache (tests, and after a promotion in this process)."""
        self._active = None


def directory_parameters() -> dict[str, JsonValue]:
    """The worker's standard parameters for source flows (``VIBESOAR_SIGNALS_*``)."""
    config = directory()
    domains: list[JsonValue] = [d for d in sorted(config.internal_domains)]
    netbios: list[JsonValue] = [n for n in sorted(config.internal_netbios)]
    return {"internal_domains": domains, "internal_netbios": netbios}


@dataclass
class FlowNormaliser:
    """Runs the source's promoted flow, or the built-in normaliser if there is none."""

    source: str
    fallback: Normaliser
    runtime: SyncRuntime
    timeout_seconds: float = 300.0

    @property
    def source_id(self) -> str:
        return self.source

    def candidates(self) -> list[VersionRef]:
        """Every enabled, promoted flow version for this source (at most one, LR-3)."""
        return [
            v
            for v in self.runtime.active_versions()
            if v.source_id == self.source and v.stage in SOURCE_STAGES
        ]

    def active(self) -> VersionRef | None:
        """The one version PROD runs for the source; ``None`` if there is none or more
        than one (then nothing runs: :meth:`normalise_or_hold` holds the batch)."""
        found = self.candidates()
        return found[0] if len(found) == 1 else None

    def normalise(self, batch: Sequence[ConnectorEvent]) -> list[Outcome]:
        """Outcomes for every item; a failed run rejects every item (``normaliser_error``)."""
        return self.decide(batch, hold=False).outcomes

    def normalise_or_hold(self, batch: Sequence[ConnectorEvent]) -> list[Outcome]:
        """Outcomes for every item, or :class:`BatchHeld` when the flow run failed as a
        whole: the intake then keeps the batch and its cursor (LR-7)."""
        return self.decide(batch, hold=True).outcomes

    def decide(
        self, batch: Sequence[ConnectorEvent], *, hold: bool, record_origins: bool = True
    ) -> DecidedBatch:
        """The outcomes and the flow version that decided them (``None``: the built-in
        normaliser). ``hold``: a failed run raises :class:`BatchHeld` (the poll); otherwise
        it rejects every item as ``normaliser_error``, still naming the version that
        failed. ``record_origins=False``: the caller records ``signal_flow_origins``."""
        found = self.candidates()
        try:
            return self._decide(batch, found, record_origins=record_origins)
        except BatchHeld:
            if hold:
                raise
            rejected = [Outcome(e.id, Status.REJECTED, reason="normaliser_error") for e in batch]
            if len(found) == 1:
                return DecidedBatch(
                    rejected, flow_id=found[0].flow_id, flow_version=found[0].version
                )
            return DecidedBatch(rejected)

    def _decide(
        self, batch: Sequence[ConnectorEvent], found: list[VersionRef], *, record_origins: bool
    ) -> DecidedBatch:
        """Run the one flow version on the batch, or hold the batch.

        Only a run whose flow code failed on the batch may be the batch's fault; a timeout
        or a refused run is the environment's and is never quarantined. A run that could
        not even be recorded fails closed.
        """
        if len(found) > 1:
            log.error("flows ambiguous", source=self.source, flows=[v.flow_id for v in found])
            raise BatchHeld("AmbiguousFlows", item_caused=False)
        if not found:
            return DecidedBatch(self.fallback.normalise(batch))
        version = found[0]
        items: list[dict[str, JsonValue]] = [
            e.model_dump(mode="json", by_alias=True) for e in batch
        ]
        ids = [e.id for e in batch]
        if not items:
            return DecidedBatch([], flow_id=version.flow_id, flow_version=version.version)

        async def run(runner: FlowRunner) -> DecidedBatch | BatchHeld:
            outcome = await runner.run(
                version, RunEnvironment.PROD, items, parameters=directory_parameters()
            )
            if (
                record_origins
                and outcome.record.status is FlowRunStatus.SUCCEEDED
                and outcome.run_id is not None
            ):
                emitted = [
                    o.event_id for o in outcome.sink.outcomes_for(ids) if o.status is Status.EMITTED
                ]
                async with runner.sessions() as session, session.begin():
                    await store.record_origins(
                        session,
                        [signal_id(self.source, e) for e in emitted],
                        version,
                        outcome.run_id,
                    )
            if outcome.record.status is not FlowRunStatus.SUCCEEDED:
                log.warning(
                    "flow run failed",
                    flow=version.flow_id,
                    version=version.version,
                    status=outcome.record.status.value,
                    error=outcome.record.error_summary,
                )
                summary = outcome.record.error_summary or outcome.record.status.value
                flow_code_failed_on_batch = (
                    outcome.executed and outcome.record.status is FlowRunStatus.FAILED
                )
                return BatchHeld(summary, item_caused=flow_code_failed_on_batch)
            return DecidedBatch(
                outcome.sink.outcomes_for(ids),
                flow_id=version.flow_id,
                flow_version=version.version,
                run_id=outcome.run_id,
            )

        try:
            result = self.runtime.call(run, self.timeout_seconds)
        except Exception as error:
            log.error("flow run not possible", flow=version.flow_id, error=type(error).__name__)
            raise BatchHeld(
                f"FlowRunNotPossible: {type(error).__name__}", item_caused=False
            ) from None
        if isinstance(result, BatchHeld):
            raise result
        return result


_runtime: SyncRuntime | None = None


def runtime() -> SyncRuntime:
    global _runtime
    if _runtime is None:
        _runtime = SyncRuntime()
    return _runtime


def install(shared: SyncRuntime | None = None) -> list[str]:
    """Register a :class:`FlowNormaliser` for every source that has a normaliser now
    (idempotent: an installed one keeps its fallback). Returns the sources."""
    use = shared if shared is not None else runtime()
    installed: list[str] = []
    for source in normalisers.sources():
        current = normalisers.normaliser_for(source)
        if current is None:
            continue
        fallback = current.fallback if isinstance(current, FlowNormaliser) else current
        normalisers.register(FlowNormaliser(source, fallback, use))
        installed.append(source)
    return installed
