"""The Gold runtime on a kernel host for the runtime tests and the benchmark (NB-034)."""

import asyncio
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_layers.calls import listen_connect
from vibesoar_worker.capability_data.catalog import StaticNotebooks
from vibesoar_worker.capability_data.runtime import (
    EventsSink,
    GoldRuntime,
    GoldTickResult,
    GoldTickStatus,
    ReadGate,
    ScheduledReadSettings,
    SilverSink,
    silver_events,
)
from vibesoar_worker.capability_data.settings import GoldSettings
from vibesoar_worker.kernels.host import KernelHost, PortFactory, default_ports
from vibesoar_worker.kernels.lease import LocalLeases
from vibesoar_worker.kernels.spec import KernelSpec

from .conftest import Sessions, fast_kernels, gold_notebook


class Clock:
    """The runtime's and the host's clock: ``monotonic`` plus an offset the test moves."""

    def __init__(self) -> None:
        self.offset = 0.0

    def __call__(self) -> float:
        return time.monotonic() + self.offset


async def until(check: Callable[[], bool], seconds: float = 10.0) -> None:
    deadline = time.monotonic() + seconds
    while not check():
        if time.monotonic() > deadline:
            raise AssertionError("timed out")
        await asyncio.sleep(0.02)


@dataclass
class World:
    runtime: GoldRuntime
    host: KernelHost
    results: list[GoldTickResult]
    clock: Clock

    def written(self) -> list[GoldTickResult]:
        return [r for r in self.results if r.status is GoldTickStatus.WRITTEN]

    def wrote_records(self, since: int = 0) -> bool:
        return any(r.report is not None and r.report.written > 0 for r in self.results[since:])

    async def next_result(self, seconds: float = 10.0) -> GoldTickResult:
        seen = len(self.results)
        await until(lambda: len(self.results) > seen, seconds)
        return self.results[seen]


class OpenGate:
    """A scheduled read gate that is always open (NB-041: the runtime's default reads the
    capability switches and stays closed while every consumer is ``legacy``)."""

    async def open(self, consumers: frozenset[object]) -> bool:
        del consumers
        return True


class ExtraKernels:
    """The inner (Bronze) catalog of the test: fixed specs."""

    def __init__(self, specs: Sequence[KernelSpec]) -> None:
        self.specs = list(specs)

    async def kernels(self) -> list[KernelSpec]:
        return list(self.specs)


@dataclass
class Worlds:
    engine: AsyncEngine
    sessions: Sessions
    made: list[World] = field(default_factory=list)

    async def start(
        self,
        source: StaticNotebooks,
        *,
        debounce_ms: int = 200,
        settings: GoldSettings | None = None,
        now: Callable[[], datetime] | None = None,
        inner: PortFactory = default_ports,
        extra: Sequence[KernelSpec] = (),
        sinks: Sequence[SilverSink] = (),
        read_gate: ReadGate | None = None,
        reads: ScheduledReadSettings | None = None,
        events_sink: EventsSink = silver_events,
    ) -> World:
        results: list[GoldTickResult] = []
        clock = Clock()
        runtime = GoldRuntime(
            source,
            self.sessions,
            settings=settings or GoldSettings(debounce_ms=debounce_ms, poll_seconds=0.2),
            now=now if now is not None else (lambda: datetime.now(UTC)),
            clock=clock,
            observe=results.append,
            silver_sinks=sinks,
            read_gate=read_gate,
            reads=reads,
            events_sink=events_sink,
        )
        host = KernelHost(
            catalog=runtime.catalog(ExtraKernels(extra)),
            leases=LocalLeases(),
            settings=fast_kernels(),
            ports=runtime.ports(inner),
            clock=clock,
        )
        world = World(runtime=runtime, host=host, results=results, clock=clock)
        self.made.append(world)
        await host.start()
        await runtime.start(host, connect=listen_connect(self.engine))
        assert await runtime.wait_listening(5)
        return world

    async def gold(
        self, *, debounce_ms: int = 200, read: str = "all", settings: GoldSettings | None = None
    ) -> World:
        """A world with the Gold notebook, once the catch-up tick that ran when the lease
        came here has written."""
        world = await self.start(
            StaticNotebooks(gold=[gold_notebook(read=read)]),
            debounce_ms=debounce_ms,
            settings=settings,
        )
        await until(lambda: bool(world.written()))
        return world
