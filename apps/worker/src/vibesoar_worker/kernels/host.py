"""The kernel host (ND6, NB-014): the long-lived kernels this worker process holds.

Every poll (``VIBESOAR_KERNELS_POLL_SECONDS``) the host reads its catalog (the PROD
notebooks of the kernel kinds), takes the lease of every kernel it can (``lease``), and
runs one task per held kernel:

- **Intake and Gold kernels** start as soon as the lease is held, each in its own task, so
  many start in parallel (NB-003: 35 one after another take about 30 s).
- **Requests kernels** start at their first call and stop after
  ``VIBESOAR_KERNELS_IDLE_MINUTES`` without one (state ``idle``).
- **One tick at a time** per kernel, from a queue of at most ``VIBESOAR_KERNELS_QUEUE``
  waiting calls; beyond it a call fails ``kernel_busy`` at once. Each kernel has its own
  process, channel, queue and task: a notebook that sleeps in its tick delays nobody
  else's tick, not even the requests kernel of its own source.
- **Restart rules** (``restart``): two missed ticks, the memory limit or a crash restart
  the kernel after a backoff; a new version, a rollback and the daily restart replace it
  between two calls; a kernel that leaves the catalog stops. A call in progress finishes
  or fails on the process it started on.
- **Calls from other processes** (``kernel_calls``, ``vibesoar_layers.calls``): for each
  held kernel the host claims its pending calls and puts them into the same queue. A
  caller in this process whose kernel another process holds goes through the queue too
  (:meth:`KernelHost.tick` decides). Operations: ``tick`` (params: the tick) and
  ``status`` (the kernel's :class:`~vibesoar_contracts.notebooks.KernelStatus`, without
  touching the kernel).

The host never logs a record value: kernel ids, versions, counts, durations and codes.
Nothing starts a host unless ``VIBESOAR_KERNELS_ENABLED=true`` (:func:`build_host`).
"""

import asyncio
import contextlib
import time
from collections import OrderedDict, deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import UUID

import structlog
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.notebooks import (
    KernelConfinement,
    KernelRestartReason,
    KernelState,
    KernelStatus,
)
from vibesoar_layers.calls import (
    Answer,
    CallClient,
    CallFailedError,
    CallRefusedError,
    CallServer,
    CallStatus,
    Delivery,
    LeaseLostError,
    Notifications,
    PendingCall,
    purge_final,
)
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.kernels import metrics
from vibesoar_worker.kernels.channel import Done, ProtocolError
from vibesoar_worker.kernels.lease import Leases, holder_of
from vibesoar_worker.kernels.process import KernelProcess, KernelStartError
from vibesoar_worker.kernels.restart import (
    BACKED_OFF,
    MEMORY_ERRORS,
    Backoff,
    due_daily,
    version_change,
)
from vibesoar_worker.kernels.settings import MISSED_TICKS, KernelSettings
from vibesoar_worker.kernels.spec import EAGER, NOTEBOOK_KIND, KernelCatalog, KernelKind, KernelSpec
from vibesoar_worker.kernels.tick import (
    OPERATIONS,
    Code,
    JsonObject,
    TickOutcome,
    TickPort,
    TickRequest,
    TickStatus,
)

log = structlog.get_logger(__name__)

TICK_OPERATION: Final = "tick"
STATUS_OPERATION: Final = "status"
CHECK_SECONDS: Final = 1.0
"""How often an idle kernel's task looks at its clock, memory and process."""
SEEN_CALLS: Final = 1024
SAFETY_SECONDS: Final = 30.0
PURGE_EVERY: Final = timedelta(minutes=10)
CALL_CODES: Final = frozenset(
    {
        Code.KERNEL_BUSY,
        Code.KERNEL_UNAVAILABLE,
        Code.KERNEL_STOPPED,
        Code.LEASE_LOST,
        Code.OPERATION_REFUSED,
    }
)
"""A tick that did not run for one of these fails its kernel call with the code."""
CONFINEMENT: Final = list(KernelConfinement)

PortFactory = Callable[[KernelSpec, TickRequest], TickPort]
TickObserver = Callable[[KernelSpec, TickRequest, TickOutcome], None]
"""Called after every tick this host ran, local or for a kernel call (NB-023's request
shadow: ``vibesoar_worker.kernels.shadow.observe_requests``; NB-034b's PROD events reads of
the Gold runtime: ``capability_data.runtime``, through :meth:`KernelHost.add_observer`).
Must not wait or raise."""
Clock = Callable[[], float]
Now = Callable[[], datetime]


def default_ports(_spec: KernelSpec, _request: TickRequest) -> TickPort:
    """No broker and no stores: every notebook call is refused (NB-021 and NB-034 bring
    the real ports)."""
    return TickPort()


def _utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass
class _Job:
    request: TickRequest
    port: TickPort
    deadline: float
    """On the event loop's clock."""
    future: "asyncio.Future[TickOutcome]"


@dataclass
class _Slot:
    """One kernel of the catalog, and its process while this host holds its lease."""

    spec: KernelSpec
    backoff: Backoff
    pending: tuple[KernelSpec, KernelRestartReason] | None = None
    retire: bool = False
    held: bool = False
    process: KernelProcess | None = None
    started: float | None = None
    """The host's clock when the process got ready."""
    running_since: datetime | None = None
    queue: deque[_Job] = field(default_factory=deque)
    wake: asyncio.Event = field(default_factory=asyncio.Event)
    missed: int = 0
    ticks: int = 0
    last_tick_seconds: float | None = None
    restarts: deque[float] = field(default_factory=deque)
    last_restart: tuple[KernelRestartReason, datetime] | None = None
    not_before: float = 0.0
    last_used: float = 0.0
    start_error: str | None = None
    current: _Job | None = None
    """The call whose tick runs now."""
    runner: asyncio.Task[None] | None = None
    server: asyncio.Task[None] | None = None

    @property
    def kernel_id(self) -> str:
        return self.spec.kernel_id

    @property
    def kind(self) -> KernelKind:
        return self.spec.kind


class KernelHost:
    """The kernels of this process. Start with :meth:`start`, end with :meth:`aclose`."""

    def __init__(
        self,
        *,
        catalog: KernelCatalog,
        leases: Leases,
        settings: KernelSettings | None = None,
        ports: PortFactory = default_ports,
        server: CallServer | None = None,
        client: CallClient | None = None,
        sessions: async_sessionmaker[AsyncSession] | None = None,
        notifications: Notifications | None = None,
        sandbox: SandboxSettings | None = None,
        intake_timeout: float | None = None,
        clock: Clock = time.monotonic,
        now: Now = _utcnow,
        observe: TickObserver | None = None,
    ) -> None:
        self.settings = settings or KernelSettings()
        self._observers: list[TickObserver] = [] if observe is None else [observe]
        self._catalog = catalog
        self._leases = leases
        self._ports = ports
        self._server = server
        self._client = client
        self._sessions = sessions
        self._notifications = notifications
        self._sandbox = sandbox or SandboxSettings()
        self._intake_timeout = intake_timeout or self.settings.tick_timeout_seconds
        self._clock = clock
        self._now = now
        self._slots: dict[str, _Slot] = {}
        self._supervisor: asyncio.Task[None] | None = None
        self._closing = False
        self._last_purge = 0.0
        self._lock = asyncio.Lock()
        self._forfeits: set[asyncio.Task[None]] = set()

    @property
    def holder(self) -> str:
        return self._leases.holder

    def add_observer(self, observe: TickObserver) -> None:
        """One more :data:`TickObserver`, after the ones given before (NB-034b)."""
        self._observers.append(observe)

    async def start(self) -> None:
        """Take the leases and start the kernels of the first catalog read, then keep
        polling in the background."""
        await self._leases.start(self._lost)
        await self.refresh()
        self._supervisor = asyncio.create_task(self._supervise(), name="kernel-host")

    async def aclose(self) -> None:
        """Stop every kernel (``stop``, then a kill), give the leases back."""
        self._closing = True
        supervisor, self._supervisor = self._supervisor, None
        if supervisor is not None:
            supervisor.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await supervisor
        async with self._lock:
            for slot in list(self._slots.values()):
                await self._end(slot, Code.KERNEL_STOPPED)
            self._slots.clear()
        for forfeit in list(self._forfeits):
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await forfeit
        await self._leases.aclose()
        self._gauges()

    async def _supervise(self) -> None:
        """Poll every ``poll_seconds``; a failed poll is retried by the next one, and the
        kernels keep running meanwhile."""
        while True:
            await asyncio.sleep(self.settings.poll_seconds)
            try:
                await self.refresh()
            except Exception as error:
                log.warning("kernels.refresh_failed", error=type(error).__name__)

    async def refresh(self) -> None:
        """One poll: read the catalog, apply versions and stops, take free leases. A
        catalog outage keeps what runs."""
        async with self._lock:
            try:
                specs = list(await self._catalog.kernels())
            except Exception as error:
                log.warning("kernels.catalog_failed", error=type(error).__name__)
                specs = None
            if specs is not None:
                await self._apply(specs)
            for slot in list(self._slots.values()):
                if (
                    not slot.held
                    and not self._closing
                    and await self._leases.acquire(slot.kernel_id)
                ):
                    self._hold(slot)
                slot.wake.set()
            await self._purge()
            self._gauges()

    async def _apply(self, specs: list[KernelSpec]) -> None:
        desired: dict[str, KernelSpec] = {}
        for spec in specs:
            desired.setdefault(spec.kernel_id, spec)
        for kernel_id, slot in list(self._slots.items()):
            if kernel_id not in desired:
                await self._end(slot, Code.KERNEL_STOPPED, reason=KernelRestartReason.SOURCE_STOP)
                del self._slots[kernel_id]
        for kernel_id, spec in desired.items():
            existing = self._slots.get(kernel_id)
            if existing is None:
                self._slots[kernel_id] = _Slot(
                    spec=spec,
                    backoff=Backoff(
                        self.settings.backoff_seconds, self.settings.backoff_max_seconds
                    ),
                )
                continue
            target = existing.pending[0] if existing.pending is not None else existing.spec
            if target.same_run(spec):
                continue
            if existing.process is None:
                existing.spec, existing.pending = spec, None
            else:
                existing.pending = (spec, version_change(existing.spec.version, spec.version))
            existing.wake.set()

    async def _purge(self) -> None:
        if self._sessions is None or self._server is None:
            return
        now = self._clock()
        if now - self._last_purge < PURGE_EVERY.total_seconds():
            return
        self._last_purge = now
        try:
            async with self._sessions() as session, session.begin():
                await purge_final(session)
        except (SQLAlchemyError, OSError) as error:
            log.warning("kernels.purge_failed", error=type(error).__name__)

    def _hold(self, slot: _Slot) -> None:
        slot.held = True
        slot.missed = 0
        slot.last_used = self._clock()
        slot.runner = asyncio.create_task(self._run(slot), name=f"kernel:{slot.kernel_id}")
        if self._server is not None:
            slot.server = asyncio.create_task(
                self._serve_calls(slot), name=f"kernel-calls:{slot.kernel_id}"
            )

    def _lost(self, kernel_ids: frozenset[str]) -> None:
        """The lease is gone: stop at once, never wait for a tick (the next holder may
        already run the kernel). The leases forget it in the same step (the call queue
        may have told first), so the next poll takes it only with its lock again."""
        forfeit = self._leases.forfeit(kernel_ids)
        if forfeit is not None:
            self._forfeits.add(forfeit)
            forfeit.add_done_callback(self._forfeits.discard)
        for kernel_id in kernel_ids:
            slot = self._slots.get(kernel_id)
            if slot is None or not slot.held:
                continue
            slot.held = False
            for task in (slot.runner, slot.server):
                if task is not None:
                    task.cancel()
            slot.runner = slot.server = None
            self._fail_queue(slot, Code.LEASE_LOST)
        self._gauges()

    async def _end(
        self, slot: _Slot, code: Code, *, reason: KernelRestartReason | None = None
    ) -> None:
        """Stop a slot's kernel and give its lease back."""
        slot.retire = True
        slot.wake.set()
        runner, server = slot.runner, slot.server
        slot.runner = slot.server = None
        if server is not None:
            server.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await server
        if runner is not None:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await asyncio.wait_for(runner, self.settings.stop_seconds + 10)
        if slot.process is not None:
            await slot.process.close()
            slot.process = None
        if reason is not None and slot.started is not None:
            metrics.RESTARTS.labels(slot.kernel_id, reason.value).inc()
        self._fail_queue(slot, code)
        if slot.held:
            slot.held = False
            await self._leases.release(slot.kernel_id)
        with contextlib.suppress(KeyError):
            metrics.RSS_BYTES.remove(slot.kernel_id)

    def _fail_queue(self, slot: _Slot, code: Code) -> None:
        while slot.queue:
            job = slot.queue.popleft()
            if not job.future.done():
                job.future.set_result(TickOutcome.not_run(slot.kernel_id, code))

    def _gauges(self) -> None:
        for kind in KernelKind:
            running = sum(
                1
                for s in self._slots.values()
                if s.kind is kind and s.process is not None and s.process.alive
            )
            metrics.RUNNING.labels(kind.value).set(running)

    async def _run(self, slot: _Slot) -> None:
        """The kernel's task. An error in one call is never the end of it: the kernel
        restarts and the calls go on. When the task ends, a stopping or closing kernel
        ends cleanly (``stop``), and a kernel whose lease is lost is killed at once."""
        try:
            while True:
                try:
                    await self._between(slot)
                    if slot.retire:
                        break
                    job = self._next_job(slot)
                    if job is None:
                        await self._wait(slot)
                        continue
                    slot.current = job
                    await self._serve(slot, job)
                    slot.current = None
                except (OSError, ProtocolError, SQLAlchemyError) as error:
                    log.warning(
                        "kernels.task_error", kernel_id=slot.kernel_id, error=type(error).__name__
                    )
                    self._finish(slot, Code.KERNEL_LOST)
                    await self._restart(slot, KernelRestartReason.CRASH)
        finally:
            self._finish(slot, Code.KERNEL_STOPPED if slot.retire else Code.LEASE_LOST)
            process, slot.process = slot.process, None
            if process is not None:
                if slot.retire:
                    await process.stop()
                else:
                    await process.close()
            self._gauges()

    def _finish(self, slot: _Slot, code: Code) -> None:
        """The call in progress, if its tick could not finish, ends with ``code``."""
        job, slot.current = slot.current, None
        if job is not None and not job.future.done():
            job.future.set_result(TickOutcome.not_run(slot.kernel_id, code))

    def _next_job(self, slot: _Slot) -> _Job | None:
        while slot.queue:
            job = slot.queue.popleft()
            if not job.future.done():
                return job
        return None

    async def _wait(self, slot: _Slot) -> None:
        slot.wake.clear()
        if slot.queue or slot.retire:
            return
        waits: list[asyncio.Future[object]] = [asyncio.ensure_future(slot.wake.wait())]
        if slot.process is not None:
            waits.append(asyncio.ensure_future(slot.process.wait_exit()))
        try:
            await asyncio.wait(waits, timeout=CHECK_SECONDS, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for wait in waits:
                wait.cancel()

    async def _between(self, slot: _Slot) -> None:
        """What happens between two calls: replacements, the daily restart, memory, a
        crash while idle, the idle stop, and the start of an eager kernel. A stopping
        kernel never starts again."""
        if slot.retire:
            return
        process = slot.process
        if process is not None and not process.alive:
            log.warning("kernels.exited", kernel_id=slot.kernel_id, code=process.returncode)
            await self._restart(slot, KernelRestartReason.CRASH)
        if slot.pending is not None:
            spec, reason = slot.pending
            slot.pending = None
            await self._replace(slot, reason, spec)
        process = slot.process
        if (
            process is not None
            and slot.started is not None
            and due_daily(slot.started, self._clock(), self.settings.restart_hours)
        ):
            await self._replace(slot, KernelRestartReason.DAILY, slot.spec)
        if self._over_memory(slot):
            await self._restart(slot, KernelRestartReason.MEMORY)
        process = slot.process
        idle = self._clock() - slot.last_used
        if (
            process is not None
            and slot.kind is KernelKind.REQUESTS
            and not slot.queue
            and idle >= self.settings.idle_minutes * 60
        ):
            log.info("kernels.idle_stop", kernel_id=slot.kernel_id)
            slot.process = None
            slot.started = None
            await process.stop()
            self._gauges()
        if slot.process is None and slot.kind in EAGER and self._clock() >= slot.not_before:
            await self._start(slot)

    def _over_memory(self, slot: _Slot) -> bool:
        """The kernel's RSS (also the gauge); ``True`` above the kill limit."""
        process = slot.process
        rss = process.rss_bytes() if process is not None else None
        if rss is None:
            return False
        metrics.RSS_BYTES.labels(slot.kernel_id).set(rss)
        if rss <= self.settings.rss_limit_bytes:
            return False
        log.warning("kernels.memory_limit", kernel_id=slot.kernel_id, rss_bytes=rss)
        return True

    async def _start(self, slot: _Slot) -> bool:
        if not self._leases.valid(slot.kernel_id):
            return False
        process = KernelProcess(slot.spec, self.settings, self._sandbox)
        try:
            await process.start()
        except KernelStartError as error:
            slot.start_error = error.code
            slot.not_before = self._clock() + slot.backoff.next_wait()
            log.warning(
                "kernels.start_failed",
                kernel_id=slot.kernel_id,
                version=slot.spec.version,
                code=error.code,
            )
            return False
        slot.process = process
        slot.start_error = None
        slot.started = self._clock()
        slot.running_since = self._now()
        slot.last_used = self._clock()
        slot.ticks = 0
        slot.missed = 0
        log.info(
            "kernels.started",
            kernel_id=slot.kernel_id,
            version=slot.spec.version,
            landlock_abi=process.landlock_abi,
        )
        self._gauges()
        return True

    def _restarted(self, slot: _Slot, reason: KernelRestartReason) -> None:
        metrics.RESTARTS.labels(slot.kernel_id, reason.value).inc()
        now = self._clock()
        slot.restarts.append(now)
        while slot.restarts and now - slot.restarts[0] > 86400:
            slot.restarts.popleft()
        slot.last_restart = (reason, self._now())
        log.info("kernels.restart", kernel_id=slot.kernel_id, reason=reason.value)

    async def _restart(self, slot: _Slot, reason: KernelRestartReason) -> None:
        """Kill now; start again after the backoff (eager kinds) or at the next call."""
        process, slot.process = slot.process, None
        slot.started = None
        if process is not None:
            await process.close()
        self._restarted(slot, reason)
        slot.missed = 0
        wait = slot.backoff.next_wait() if reason in BACKED_OFF else 0.0
        slot.not_before = self._clock() + wait
        self._gauges()

    async def _replace(self, slot: _Slot, reason: KernelRestartReason, spec: KernelSpec) -> None:
        """A new process for ``spec``, at once; the old one gets ``stop``. A requests
        kernel's next process starts with its next call, which may wait."""
        process, slot.process = slot.process, None
        slot.started = None
        slot.spec = spec
        if process is None:
            return
        await process.stop()
        self._restarted(slot, reason)
        slot.not_before = self._clock()
        slot.backoff.reset()
        if slot.kind not in EAGER:
            slot.last_used = self._clock()
        self._gauges()

    async def _serve(self, slot: _Slot, job: _Job) -> None:
        """Run the job's tick and settle its future; an observer never fails a tick."""
        loop = asyncio.get_running_loop()
        outcome = await self._tick(slot, job, loop)
        metrics.TICKS.labels(
            slot.kind.value,
            outcome.status.value if outcome.code is None else outcome.code.value,
        ).inc()
        if not job.future.done():
            job.future.set_result(outcome)
        for observe in self._observers:
            try:
                observe(slot.spec, job.request, outcome)
            except Exception as error:
                log.warning(
                    "kernels.observer_failed", kernel_id=slot.kernel_id, error=type(error).__name__
                )

    async def _tick(self, slot: _Slot, job: _Job, loop: asyncio.AbstractEventLoop) -> TickOutcome:
        kernel_id = slot.kernel_id
        if job.deadline - loop.time() <= 0:
            return TickOutcome.not_run(kernel_id, Code.TICK_TIMEOUT)
        if not self._leases.valid(kernel_id):
            return TickOutcome.not_run(kernel_id, Code.LEASE_LOST)
        if slot.process is None:
            wait = slot.not_before - self._clock()
            if wait >= job.deadline - loop.time():
                return TickOutcome.not_run(kernel_id, Code.KERNEL_UNAVAILABLE)
            if wait > 0:
                await asyncio.sleep(wait)
            if not await self._start(slot):
                return TickOutcome.not_run(kernel_id, Code.KERNEL_UNAVAILABLE)
        process = slot.process
        if process is None:
            return TickOutcome.not_run(kernel_id, Code.KERNEL_UNAVAILABLE)
        remaining = job.deadline - loop.time()
        started = loop.time()
        slot.last_used = self._clock()
        try:
            done = await process.tick(job.request, job.port, remaining)
        except TimeoutError:
            seconds = loop.time() - started
            slot.missed += 1
            log.warning(
                "kernels.tick_missed", kernel_id=kernel_id, missed=slot.missed, seconds=seconds
            )
            if slot.missed >= MISSED_TICKS:
                await self._restart(slot, KernelRestartReason.MISSED_TICKS)
            return TickOutcome.not_run(kernel_id, Code.TICK_TIMEOUT, seconds)
        except ProtocolError as error:
            seconds = loop.time() - started
            log.warning("kernels.kernel_lost", kernel_id=kernel_id, code=error.code)
            await self._restart(slot, KernelRestartReason.CRASH)
            return TickOutcome.not_run(kernel_id, Code.KERNEL_LOST, seconds)
        finally:
            slot.last_used = self._clock()
        seconds = loop.time() - started
        metrics.TICK_SECONDS.observe(seconds)
        slot.missed = 0
        slot.ticks += 1
        slot.last_tick_seconds = seconds
        slot.backoff.reset()
        outcome = _outcome(kernel_id, done, seconds, job.port)
        if (done.error is not None and done.error.type in MEMORY_ERRORS) or self._over_memory(slot):
            await self._restart(slot, KernelRestartReason.MEMORY)
        return outcome

    def kernel_ids(self) -> list[str]:
        return sorted(self._slots)

    def held(self) -> list[str]:
        """The kernels whose lease this process holds and may use now."""
        return sorted(k for k, s in self._slots.items() if self._holds(s))

    def _holds(self, slot: _Slot) -> bool:
        return slot.held and self._leases.valid(slot.kernel_id)

    async def tick(
        self,
        kernel_id: str,
        request: TickRequest,
        *,
        timeout: float | None = None,  # noqa: ASYNC109 - the tick's own deadline
        port: TickPort | None = None,
    ) -> TickOutcome:
        """One tick of ``kernel_id`` within ``timeout``, wherever its lease is held.

        Here: queued for its kernel with ``port`` (default: the host's port factory).
        Elsewhere: a ``tick`` kernel call; the holder's port factory serves it and its
        :meth:`TickPort.summary` comes back in :attr:`TickOutcome.port`, so a caller reads
        the summary in both cases. Never raises for the kernel's sake: a tick that cannot
        run comes back ``not_run`` with its code (NFR-12).

        A lease held here whose last heartbeat is too old to use waits for the next
        heartbeat, which confirms the lease or loses it: never a local tick on a lease that
        may have moved."""
        slot = self._slots.get(kernel_id)
        if slot is None:
            return TickOutcome.not_run(kernel_id, Code.KERNEL_STOPPED)
        seconds = timeout if timeout is not None else self._timeout(slot)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + seconds
        while True:
            remaining = deadline - loop.time()
            if self._holds(slot):
                use = port if port is not None else self._port(slot.spec, request)
                return await self._local(slot, request, use, remaining)
            if not slot.held:
                return await self._remote(kernel_id, request, remaining)
            if remaining <= 0:
                return TickOutcome.not_run(kernel_id, Code.TICK_TIMEOUT, seconds)
            await asyncio.sleep(min(remaining, self.settings.heartbeat_seconds / 3))
            current = self._slots.get(kernel_id)
            if current is None:
                return TickOutcome.not_run(kernel_id, Code.KERNEL_STOPPED)
            slot = current

    def _timeout(self, slot: _Slot) -> float:
        if slot.kind is KernelKind.INTAKE:
            return self._intake_timeout
        return self.settings.tick_timeout_seconds

    def _port(self, spec: KernelSpec, request: TickRequest) -> TickPort:
        return self._ports(spec, request)

    async def _local(
        self,
        slot: _Slot,
        request: TickRequest,
        port: TickPort,
        timeout: float,  # noqa: ASYNC109 - the tick's own deadline
    ) -> TickOutcome:
        """Queue the tick for the kernel's task, which always settles its future; the
        outer bound is a safety net only."""
        if request.operation not in OPERATIONS[slot.spec.meta.kind]:
            return TickOutcome.not_run(slot.kernel_id, Code.OPERATION_REFUSED)
        if slot.retire:
            return TickOutcome.not_run(slot.kernel_id, Code.KERNEL_STOPPED)
        if len(slot.queue) >= self.settings.queue:
            return TickOutcome.not_run(slot.kernel_id, Code.KERNEL_BUSY)
        loop = asyncio.get_running_loop()
        future: asyncio.Future[TickOutcome] = loop.create_future()
        slot.queue.append(_Job(request, port, loop.time() + timeout, future))
        slot.wake.set()
        try:
            async with asyncio.timeout(timeout + self.settings.stop_seconds + SAFETY_SECONDS):
                return await asyncio.shield(future)
        except TimeoutError:
            future.cancel()
            return TickOutcome.not_run(slot.kernel_id, Code.TICK_TIMEOUT, timeout)
        except asyncio.CancelledError:
            future.cancel()
            raise

    async def _remote(
        self,
        kernel_id: str,
        request: TickRequest,
        timeout: float,  # noqa: ASYNC109 - the call's deadline, stored in its row
    ) -> TickOutcome:
        if self._client is None or self._sessions is None:
            return TickOutcome.not_run(kernel_id, Code.KERNEL_UNAVAILABLE)
        try:
            async with self._sessions() as session, session.begin():
                holder = await holder_of(session, kernel_id)
            if holder is None:
                return TickOutcome.not_run(kernel_id, Code.KERNEL_UNAVAILABLE)
            result = await self._client.submit(
                kernel_id, TICK_OPERATION, request.to_json(), timeout
            )
        except CallRefusedError:
            return TickOutcome.not_run(kernel_id, Code.OPERATION_REFUSED)
        except (SQLAlchemyError, OSError) as error:
            log.warning("kernels.call_failed", kernel_id=kernel_id, error=type(error).__name__)
            return TickOutcome.not_run(kernel_id, Code.KERNEL_UNAVAILABLE)
        if result.status is CallStatus.EXPIRED:
            return TickOutcome.not_run(kernel_id, Code.TICK_TIMEOUT, timeout)
        if result.status is CallStatus.ANSWERED and result.answer is not None:
            try:
                return TickOutcome.from_json(kernel_id, result.answer.get("tick"))
            except ValueError:
                return TickOutcome.not_run(kernel_id, Code.KERNEL_UNAVAILABLE)
        code = result.error_code
        known = {c.value: c for c in Code}
        return TickOutcome.not_run(kernel_id, known.get(code or "", Code.KERNEL_UNAVAILABLE))

    async def _serve_calls(self, slot: _Slot) -> None:
        """Claim the kernel's pending calls and queue them like local ones."""
        server = self._server
        if server is None:
            return
        kernel_id = slot.kernel_id
        seen: OrderedDict[UUID, None] = OrderedDict()
        running: set[asyncio.Task[None]] = set()
        next_sweep = 0.0
        loop = asyncio.get_running_loop()
        try:
            with self._watch(kernel_id) as woken:
                while slot.held:
                    woken.clear()
                    calls: list[PendingCall] = []
                    try:
                        if loop.time() >= next_sweep:
                            await server.expire_overdue(kernel_id)
                            next_sweep = loop.time() + 1.0
                        calls = await server.claim(kernel_id)
                    except LeaseLostError:
                        self._lost(frozenset({kernel_id}))
                        return
                    except (SQLAlchemyError, OSError) as error:
                        log.warning(
                            "kernels.claim_failed", kernel_id=kernel_id, error=type(error).__name__
                        )
                    for call in calls:
                        if call.id in seen:
                            continue
                        seen[call.id] = None
                        while len(seen) > SEEN_CALLS:
                            seen.popitem(last=False)
                        task = asyncio.create_task(self._call(slot, call))
                        running.add(task)
                        task.add_done_callback(running.discard)
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(woken.wait(), self.settings.heartbeat_seconds / 3)
        finally:
            for task in running:
                task.cancel()

    @contextlib.contextmanager
    def _watch(self, kernel_id: str) -> Iterator[asyncio.Event]:
        if self._notifications is None:
            yield asyncio.Event()
            return
        with self._notifications.watch(kernel_id) as event:
            yield event

    async def _call(self, slot: _Slot, call: PendingCall) -> None:
        server = self._server
        if server is None:
            return

        async def handler(pending: PendingCall) -> Answer:
            return await self._answer(slot, pending)

        try:
            delivery = await server.handle(call, handler)
        except (SQLAlchemyError, OSError) as error:
            log.warning(
                "kernels.answer_failed",
                kernel_id=slot.kernel_id,
                call_id=str(call.id),
                error=type(error).__name__,
            )
            return
        if delivery is Delivery.LEASE_LOST:
            self._lost(frozenset({slot.kernel_id}))

    async def _answer(self, slot: _Slot, call: PendingCall) -> Answer:
        if call.operation == STATUS_OPERATION:
            return Answer(answer=self.status_of(slot).model_dump(mode="json", by_alias=True))
        if call.operation != TICK_OPERATION:
            raise CallFailedError(Code.OPERATION_REFUSED.value)
        try:
            request = TickRequest.from_json(call.params)
        except ValueError:
            raise CallFailedError(Code.OPERATION_REFUSED.value) from None
        port = self._port(slot.spec, request)
        outcome = await self._local(slot, request, port, max(call.remaining(), 0.001))
        if outcome.code is not None and outcome.code in CALL_CODES:
            raise CallFailedError(outcome.code.value)
        refs = outcome.answer.refs if outcome.answer is not None else ()
        return Answer(answer={"tick": outcome.to_json()}, refs=refs)

    def status(self, kernel_id: str) -> KernelStatus | None:
        slot = self._slots.get(kernel_id)
        return self.status_of(slot) if slot is not None and self._holds(slot) else None

    def statuses(self) -> list[KernelStatus]:
        return [self.status_of(s) for _, s in sorted(self._slots.items()) if self._holds(s)]

    def status_of(self, slot: _Slot) -> KernelStatus:
        process = slot.process
        running = process is not None and process.alive
        requests = slot.kind is KernelKind.REQUESTS
        if running:
            state = KernelState.RUNNING
        elif not slot.held or slot.retire:
            state = KernelState.STOPPED
        elif requests:
            state = KernelState.IDLE
        elif slot.last_restart is not None:
            state = KernelState.RESTARTING
        else:
            state = KernelState.STARTING
        reason, restarted_at = slot.last_restart or (None, None)
        return KernelStatus(
            kernel_id=slot.kernel_id,
            notebook_id=slot.spec.notebook_id,
            kind=NOTEBOOK_KIND[slot.kind],
            version=slot.spec.version,
            state=state,
            holder=self.holder if slot.held else None,
            running_since=slot.running_since if running else None,
            ticks=slot.ticks,
            interval_seconds=slot.spec.interval_seconds,
            missed_ticks=slot.missed,
            last_tick_seconds=slot.last_tick_seconds,
            tick_timeout_seconds=self._timeout(slot),
            rss_bytes=process.rss_bytes() if running and process is not None else None,
            memory_limit_bytes=self.settings.memory_bytes,
            restarts_last_day=len(slot.restarts),
            last_restart_reason=reason,
            last_restart_at=restarted_at,
            restart_every_hours=self.settings.restart_hours,
            queue_depth=len(slot.queue) if requests else None,
            queue_limit=self.settings.queue if requests else None,
            idle_stop_minutes=self.settings.idle_minutes if requests else None,
            confinement=CONFINEMENT,
        )

    def pid(self, kernel_id: str) -> int | None:
        """The process id of a running kernel (tests, the stack check)."""
        slot = self._slots.get(kernel_id)
        process = slot.process if slot is not None else None
        return process.pid if process is not None and process.alive else None

    def readiness_warnings(self) -> list[str]:
        """``kernels_lease_down`` and ``kernel_unavailable:<id>``: in memory, never waits
        on a kernel (ND7)."""
        warnings: list[str] = []
        if self._slots and not self._leases.healthy:
            warnings.append("kernels_lease_down")
        for kernel_id, slot in sorted(self._slots.items()):
            if slot.held and slot.process is None and slot.start_error is not None:
                warnings.append(f"kernel_unavailable:{kernel_id}")
        return warnings


def _outcome(kernel_id: str, done: Done, seconds: float, port: TickPort) -> TickOutcome:
    """The outcome of a tick that ran; a port's summary never fails the tick."""
    state = done.state
    try:
        summary: JsonObject = port.summary()
    except Exception:
        summary = {}
    return TickOutcome(
        kernel_id=kernel_id,
        status=TickStatus.DONE if done.error is None else TickStatus.FAILED,
        number=state.number,
        error=done.error,
        advanced=state.advanced,
        answer=state.answer,
        fetched=tuple(state.fetched),
        seconds=seconds,
        port=summary,
    )


_current: KernelHost | None = None


def install(host: KernelHost | None) -> KernelHost | None:
    """Make ``host`` this process's host (for ``/readyz``); returns the previous one."""
    global _current
    previous, _current = _current, host
    return previous


def current() -> KernelHost | None:
    return _current


def readiness_warnings() -> list[str]:
    host = _current
    return host.readiness_warnings() if host is not None else []
