"""Ticks the kernel host makes itself: ``metadata.knots.schedule`` (ND5, NB-034).

A tick is normally one call of an existing caller (the intake's poll, a query). From
NB-034 on a Silver or a Gold notebook may declare ``schedule.everySeconds``: the host then
ticks on its own, for

- **Gold** (``gold:<capability>``): a tick every interval besides the ticks after a Silver
  change (``vibesoar_worker.capability_data``), so a lost notification costs one interval;
- **Silver** of a source that has **no caller** once its consumers read Gold: an
  ``inventory`` tick and an ``events`` tick with a cursor of the source's intake kernel
  (``intake:<source>``), sealed by the broker like every other read, so the Silver notebook
  has Bronze to read; only while a consumer of that Silver is switched to ``gold`` (NB-041,
  ``capability_data.runtime``: the scheduler only says when, the runtime decides whether).

The bounds are 5 s to 24 h (:data:`MIN_SECONDS`, :data:`MAX_SECONDS`): the contract
(``NotebookSchedule``) allows 1 s, the host refuses what would tick faster than the
intake's poll or less than daily (``ScheduleError``, the spec is left out and counted).

:class:`Scheduler` keeps one entry per key. The first tick of an entry is spread over its
interval by a hash of its key (NB-003: aligned ticks cost five times as much as spread
ones), at most over :data:`FIRST_SPREAD_SECONDS` (NB-092); the next ones follow the
interval on the scheduler's clock (injected, so a test can move it). A tick still running
when the next one is due is skipped, never doubled
(``knots_scheduled_ticks_total{kind,outcome="skipped"}``); a failed fire is counted and the
schedule goes on. Nothing here holds a record value: keys, kinds, intervals and counts.
"""

import asyncio
import contextlib
import hashlib
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

import structlog
from prometheus_client import Counter

from vibesoar_contracts.notebooks import SCHEDULED_KINDS, NotebookMeta

log = structlog.get_logger(__name__)

MIN_SECONDS: Final = 5
"""The shortest interval: the intake's poll (ADR 0021 section 4)."""
MAX_SECONDS: Final = 24 * 3600
"""The longest interval: a kernel lives at most 24 h (``VIBESOAR_KERNELS_RESTART_HOURS``)."""
FIRST_SPREAD_SECONDS: Final = 300
"""The first tick of an entry comes within this long of its start, spread by its key: an
interval of hours (Tenable's 6 h read) would otherwise leave its consumers without data for
hours after a start, and an equivalence run of them without evidence (NB-092)."""
RESOLUTION_SECONDS: Final = 0.25
"""How often the loop looks at its entries when none is due sooner."""

SCHEDULED_TICKS: Final = Counter(
    "knots_scheduled_ticks_total",
    "Ticks the kernel host made itself (metadata.knots.schedule), by kind and outcome.",
    ["kind", "outcome"],
)


class ScheduleKind(StrEnum):
    GOLD = "gold"
    SILVER = "silver"


class ScheduleError(ValueError):
    """A schedule outside the bounds, or on a kind without one. No value in the message."""


def every_seconds(meta: NotebookMeta) -> int | None:
    """The notebook's interval in seconds, ``None`` without a schedule; ``ScheduleError``
    outside 5 s to 24 h or for a kind that has no schedule."""
    if meta.schedule is None:
        return None
    if meta.kind not in SCHEDULED_KINDS:
        raise ScheduleError("only Silver and Gold notebooks have their own schedule")
    seconds = meta.schedule.every_seconds
    if not MIN_SECONDS <= seconds <= MAX_SECONDS:
        raise ScheduleError("a schedule ticks every 5 s to 24 h")
    return seconds


@dataclass(frozen=True)
class Scheduled:
    """One entry: ``key`` names what is ticked (``gold:<capability>``,
    ``silver:<source>``), ``kind`` labels the metric."""

    key: str
    kind: ScheduleKind
    every_seconds: int

    def __post_init__(self) -> None:
        if not MIN_SECONDS <= self.every_seconds <= MAX_SECONDS:
            raise ScheduleError("a schedule ticks every 5 s to 24 h")


Fire = Callable[[Scheduled], Awaitable[None]]


def phase(key: str, every: int) -> float:
    """Where in its interval an entry first ticks: a stable spread by its key."""
    digest = int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big")
    return (digest % (every * 1000)) / 1000.0


@dataclass
class _Entry:
    scheduled: Scheduled
    due: float
    running: asyncio.Task[None] | None = None
    fired: int = 0
    skipped: int = 0


@dataclass
class Scheduler:
    """The scheduled ticks of one process. ``set`` the entries (every catalog poll),
    ``start`` the loop or call :meth:`run_due` yourself (tests)."""

    fire: Fire
    clock: Callable[[], float] = time.monotonic
    resolution: float = RESOLUTION_SECONDS
    _entries: dict[str, _Entry] = field(default_factory=dict)
    _task: asyncio.Task[None] | None = None
    _wake: asyncio.Event = field(default_factory=asyncio.Event)

    def set(self, entries: Iterable[Scheduled]) -> None:
        """The entries that should tick now: new ones start at their phase, a changed
        interval starts again, a removed one never ticks again (one running finishes)."""
        now = self.clock()
        wanted = {e.key: e for e in entries}
        for key in list(self._entries):
            if key not in wanted:
                del self._entries[key]
        for key, scheduled in wanted.items():
            entry = self._entries.get(key)
            if entry is not None and entry.scheduled == scheduled:
                continue
            first = now + phase(key, min(scheduled.every_seconds, FIRST_SPREAD_SECONDS))
            self._entries[key] = _Entry(scheduled=scheduled, due=first)
        self._wake.set()

    def entries(self) -> list[Scheduled]:
        return [e.scheduled for _, e in sorted(self._entries.items())]

    def next_due(self, key: str) -> float | None:
        entry = self._entries.get(key)
        return None if entry is None else entry.due

    def counts(self, key: str) -> tuple[int, int]:
        """``(fired, skipped)`` of one entry (tests and the status)."""
        entry = self._entries.get(key)
        return (0, 0) if entry is None else (entry.fired, entry.skipped)

    async def run_due(self) -> list[str]:
        """Fire every entry that is due; returns their keys. A due entry whose previous
        tick still runs is skipped. The next due time keeps the interval's phase."""
        now = self.clock()
        fired: list[str] = []
        for key, entry in sorted(self._entries.items()):
            if entry.due > now:
                continue
            every = entry.scheduled.every_seconds
            missed = int((now - entry.due) // every) + 1
            entry.due += missed * every
            if entry.running is not None and not entry.running.done():
                entry.skipped += 1
                SCHEDULED_TICKS.labels(entry.scheduled.kind.value, "skipped").inc()
                continue
            entry.fired += 1
            entry.running = asyncio.create_task(self._fire(entry.scheduled), name=f"tick:{key}")
            fired.append(key)
        return fired

    async def _fire(self, scheduled: Scheduled) -> None:
        """Fire one scheduled tick; a failed tick never ends the schedule."""
        try:
            await self.fire(scheduled)
        except Exception as error:
            SCHEDULED_TICKS.labels(scheduled.kind.value, "failed").inc()
            log.warning(
                "kernels.scheduled_tick_failed", key=scheduled.key, error=type(error).__name__
            )
            return
        SCHEDULED_TICKS.labels(scheduled.kind.value, "fired").inc()

    async def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run(), name="kernel-schedule")

    async def _run(self) -> None:
        while True:
            await self.run_due()
            dues = [e.due for e in self._entries.values()]
            wait = self.resolution
            if dues:
                wait = max(0.0, min(min(dues) - self.clock(), self.resolution))
            self._wake.clear()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), wait)

    async def aclose(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        running = [e.running for e in self._entries.values() if e.running is not None]
        for tick in running:
            tick.cancel()
        for tick in running:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await tick


__all__ = [
    "MAX_SECONDS",
    "MIN_SECONDS",
    "SCHEDULED_TICKS",
    "Fire",
    "ScheduleError",
    "ScheduleKind",
    "Scheduled",
    "Scheduler",
    "every_seconds",
    "phase",
]
