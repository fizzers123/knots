"""One rate budget per product API, shared by every caller (NB-094).

A source declares its products' published limits in ``capability.yaml``
(``sources.<id>.rateLimits``, :class:`~vibesoar_contracts.notebooks.SourceRateLimit`): a
named budget, its windows (Microsoft's "100 calls per minute and 1,500 calls per hour" are
two), the declared requests and the query kinds that draw from it. Whoever sends one of
those requests draws from the same budget: detection's poll, a Silver schedule, a read
shadow's candidate, a canary, an enrichment lookup, UEBA.

- **Where.** :class:`~vibesoar_worker.connectors.notebooks.SealingPort` takes a slot before
  the broker sends a declared request (:meth:`RateBudgets.slot`), in the process that holds
  the kernel's lease. Every read of a source's intake kernel runs there, so the intake's
  callers share one budget. A requests kernel held by another process has its own copy:
  the headroom detection leaves (``VIBESOAR_DETECTION_POLL_BUDGET_SHARE``) is for it. A
  budget shared through the database for multi-worker deployments is a follow-up.
- **Headroom.** Every window is kept ``VIBESOAR_CONNECTOR_RATE_MARGIN_SECONDS`` (0.25 s)
  longer than declared, so the skew between our clock and the product's arrival never puts
  one call too many into its window (1 a second is one call every 1.25 s).
- **Pacing.** A call waits for its slot, at most ``VIBESOAR_CONNECTOR_RATE_MAX_WAIT_SECONDS``
  (5, under the runner's 10 s call timeout). Windows of a minute or less are paced evenly
  (Graph's sign-in logs, 5 per 10 s, take one call every 2 s), so a burst of sequential
  calls (UEBA's sign-ins per user) waits a little per call instead of failing. Longer
  windows (1,500 an hour) are counted: a call that cannot fit within the wait is skipped
  (``rate_budget``, counted in ``knots_rate_budget_skipped_total{reason="budget"}``) and
  its caller degrades that one read; detection's poll asks first
  (:meth:`RateBudget.poll_allowed`) and never sends it.
- **Pages.** One collect may page; the extra pages are debited after the call
  (:meth:`Slot.pages`). Gating each page needs a hook in the SDK's broker (a follow-up).
- **The product's own 429.** The Bronze reads' transport never resends one itself
  (``ConnectorLoader.read_broker``). Its ``Retry-After`` closes the budget for that long
  for every caller (:meth:`RateBudget.block`; a 429 without one: the budget's shortest
  window plus the headroom, :meth:`RateBudget.pause`), counted in
  ``knots_rate_budget_throttled_total``. The port resends once when the ``Retry-After``
  fits the wait; otherwise the read degrades and the cursor stays.

Paths outside the sealing port send no request through a budget: the in-process mocks
(``VIBESOAR_DEMO_CONNECTORS=mock``) and the ``content`` and ``content-baseline`` break-glass
sources. Detection's poll gate still applies wherever a budget is configured.

Nothing here holds a record value: source ids, budget names, counts and seconds.
"""

import asyncio
import bisect
import math
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Final

import structlog
from prometheus_client import Counter, Histogram
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_contracts.notebooks import SourceRateLimit

log = structlog.get_logger("vibesoar.connectors.budgets")

Clock = Callable[[], float]
"""Monotonic seconds."""
Sleep = Callable[[float], Awaitable[None]]

RATE_BUDGET: Final = "rate_budget"
"""The port's code for a call its budget skipped."""

CALLS: Final = Counter(
    "knots_rate_budget_calls_total",
    "Requests sent under a declared rate budget (pages included), per source and budget.",
    ["source", "budget"],
)
SKIPPED: Final = Counter(
    "knots_rate_budget_skipped_total",
    "Calls a rate budget did not send: budget (the declared limit, no slot within the wait) "
    "or blocked (the product's Retry-After), per source, budget and reason.",
    ["source", "budget", "reason"],
)
THROTTLED: Final = Counter(
    "knots_rate_budget_throttled_total",
    "429 answers of a product that closed its budget for the Retry-After.",
    ["source", "budget"],
)
WAIT_SECONDS: Final = Histogram(
    "knots_rate_budget_wait_seconds",
    "How long a call waited for its slot.",
    ["source", "budget"],
    buckets=(0.0, 0.1, 0.25, 0.5, 1.0, 2.0, 3.0, 5.0, 10.0),
)


class RateBudgetSettings(BaseSettings):
    """``VIBESOAR_CONNECTOR_RATE_*``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_CONNECTOR_RATE_", env_file=".env", extra="ignore", frozen=True
    )

    max_wait_seconds: float = Field(default=5.0, ge=0, le=30)
    """A call waits at most this long for its slot (under the runner's 10 s call timeout)."""
    pace_window_seconds: int = Field(default=60, ge=1, le=3600)
    """Windows at most this long are paced evenly (one call every ``seconds / calls``)."""
    margin_seconds: float = Field(default=0.25, ge=0, le=5)
    """Headroom added to every window: a call is sent as if each window were this much
    longer, so the skew between sending and the product's arrival clock (the slot-9 proof
    saw 14 ms) never puts one call too many into the product's window."""


@dataclass(frozen=True)
class Window:
    calls: int
    seconds: float


class RateBudget:
    """One declared budget of one source: a log of the times its calls were sent (or
    reserved), checked against every window.

    ``declared`` holds the windows as the manifest declares them, ``windows`` the windows
    the budget keeps: each ``margin_seconds`` longer than declared. ``_log`` holds the
    sorted times of the sent (and reserved) calls, inside the longest window. ``sent``
    counts the calls recorded since the budget was declared (pages and resends included).
    ``_poll_at`` is the poll's theoretical next time (GCRA, :meth:`poll_allowed`)."""

    def __init__(
        self,
        source: str,
        name: str,
        windows: tuple[Window, ...],
        *,
        clock: Clock = time.monotonic,
        pace_window_seconds: int = 60,
        margin_seconds: float = 0.25,
    ) -> None:
        if not windows:
            raise ValueError("a budget has at least one window")
        self.source = source
        self.name = name
        self.declared = windows
        self.windows = tuple(Window(w.calls, w.seconds + margin_seconds) for w in windows)
        self._clock = clock
        self._longest = max(w.seconds for w in self.windows)
        self._spacing = max(
            (
                kept.seconds / kept.calls
                for kept, declared in zip(self.windows, windows, strict=True)
                if declared.seconds <= pace_window_seconds
            ),
            default=0.0,
        )
        self._log: list[float] = []
        self._blocked_until = 0.0
        self.sent = 0
        self._poll_at: float | None = None

    def __repr__(self) -> str:
        return f"RateBudget({self.source!r}, {self.name!r})"

    def now(self) -> float:
        return self._clock()

    def _trim(self, now: float) -> None:
        cut = bisect.bisect_right(self._log, now - self._longest)
        if cut:
            del self._log[:cut]

    def used(self, window: Window, at: float | None = None) -> int:
        """Calls inside ``window`` ending at ``at`` (now), reserved ones included."""
        moment = self.now() if at is None else at
        self._trim(min(moment, self.now()))
        return len(self._log) - bisect.bisect_right(self._log, moment - window.seconds)

    def blocked_for(self) -> float:
        return max(0.0, self._blocked_until - self.now())

    def next_slot(self) -> float:
        """The earliest time a call fits every window, the pacing and any block."""
        now = self.now()
        self._trim(now)
        candidate = max(now, self._blocked_until)
        if self._spacing and self._log:
            candidate = max(candidate, self._log[-1] + self._spacing)
        for _ in range(len(self._log) + 2):
            moved = False
            for window in self.windows:
                start = bisect.bisect_right(self._log, candidate - window.seconds)
                inside = len(self._log) - start
                if inside >= window.calls:
                    oldest_call_to_leave = start + inside - window.calls
                    leaves = self._log[oldest_call_to_leave] + window.seconds
                    if leaves > candidate:
                        candidate, moved = leaves, True
            if not moved:
                return candidate
        return candidate

    def record(self, count: int = 1, at: float | None = None) -> None:
        moment = self.now() if at is None else at
        for _ in range(count):
            bisect.insort(self._log, moment)
        self.sent += count
        CALLS.labels(self.source, self.name).inc(count)

    def pause(self) -> float:
        """How long a 429 without ``Retry-After`` closes the budget: its shortest window,
        as kept (declared plus the headroom)."""
        return min(w.seconds for w in self.windows)

    def block(self, seconds: float) -> None:
        """The product answered 429: nothing is sent for ``seconds``."""
        self._blocked_until = max(self._blocked_until, self.now() + seconds)
        THROTTLED.labels(self.source, self.name).inc()

    def poll_interval(self, share: float) -> float:
        """The shortest interval of a caller that may use ``share`` of every window."""
        return max(w.seconds / max(1, math.floor(w.calls * share)) for w in self.windows)

    def poll_allowed(self, share: float) -> bool:
        """Whether a poll may read now: no ``Retry-After`` runs, every window still has room
        (the port would refuse it otherwise), and polls are spread at
        :meth:`poll_interval` of ``share`` (GCRA, one poll of tolerance), so the poll's own
        reads stay inside ``share`` of every window and the rest is the other callers'.
        Records nothing: the port records the read when it sends it."""
        now = self.now()
        if self.blocked_for() > 0:
            return False
        for window in self.windows:
            if self.used(window, now) >= window.calls:
                return False
        interval = self.poll_interval(share)
        due = self._poll_at if self._poll_at is not None else now
        if due > now + interval:
            return False
        self._poll_at = max(due, now) + interval
        return True


@dataclass
class Slot:
    """A sent call's slot: :meth:`pages` debits the pages after the first."""

    budget: RateBudget | None
    _paged: int = field(default=1)

    def pages(self, count: int) -> None:
        extra = count - self._paged
        if self.budget is not None and extra > 0:
            self.budget.record(extra)
            self._paged = count

    def throttled(self, retry_after: float | None) -> None:
        """The product answered 429: close the budget for its ``Retry-After``, or without
        one for the budget's shortest window (declared plus the headroom)."""
        if self.budget is not None:
            self.budget.block(retry_after if retry_after is not None else self.budget.pause())


class RateBudgetSkippedError(Exception):
    """No slot within the wait (``reason`` ``budget``) or the product's ``Retry-After``
    still runs (``blocked``). No value in the message."""

    def __init__(self, budget: RateBudget, reason: str) -> None:
        self.budget = budget
        self.reason = reason
        super().__init__(f"{budget.source}: {RATE_BUDGET} ({budget.name}, {reason})")


@dataclass(frozen=True)
class _Declared:
    limits: Mapping[str, SourceRateLimit]
    events_request: str | None


class RateBudgets:
    """The budgets of one process, by source and budget name."""

    def __init__(
        self,
        settings: RateBudgetSettings | None = None,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self.settings = settings if settings is not None else RateBudgetSettings()
        self._clock = clock
        self._sleep = sleep
        self._declared: dict[str, _Declared] = {}
        self._budgets: dict[tuple[str, str], RateBudget] = {}
        self._lock = asyncio.Lock()

    def configure(
        self,
        source: str,
        limits: Mapping[str, SourceRateLimit],
        *,
        events_request: str | None = None,
    ) -> None:
        """Declare ``source``'s budgets (a loaded notebook's manifest). A budget whose
        windows did not change keeps its log; a new or changed one starts empty."""
        previous = self._declared.get(source)
        events = events_request
        if events is None and previous is not None:
            events = previous.events_request
        self._declared[source] = _Declared(dict(limits), events)
        for owner, name in [k for k in self._budgets if k[0] == source]:
            limit = limits.get(name)
            if limit is None or _windows(limit) != self._budgets[owner, name].declared:
                del self._budgets[owner, name]

    def declared(self, source: str) -> Mapping[str, SourceRateLimit]:
        found = self._declared.get(source)
        return found.limits if found is not None else {}

    def _budget(self, source: str, name: str, limit: SourceRateLimit) -> RateBudget:
        found = self._budgets.get((source, name))
        if found is None:
            found = RateBudget(
                source,
                name,
                _windows(limit),
                clock=self._clock,
                pace_window_seconds=self.settings.pace_window_seconds,
                margin_seconds=self.settings.margin_seconds,
            )
            self._budgets[source, name] = found
        return found

    def budget(
        self, source: str, request: str | None, query_kind: str | None = None
    ) -> RateBudget | None:
        """The budget a request (of a query, its kind) of ``source`` draws from; ``None``
        when none is declared. A query kind's budget wins over its request's (the mock
        world's one ``query`` request answers every kind)."""
        for name, limit in self.declared(source).items():
            if query_kind is not None and query_kind in limit.query_kinds:
                return self._budget(source, name, limit)
        for name, limit in self.declared(source).items():
            if request is not None and request in limit.requests:
                return self._budget(source, name, limit)
        return None

    def events_budget(self, source: str) -> RateBudget | None:
        """The budget of the source's events read (detection's poll)."""
        found = self._declared.get(source)
        if found is None or found.events_request is None:
            return None
        return self.budget(source, found.events_request)

    async def slot(self, source: str, request: str | None, query_kind: str | None) -> Slot:
        """Wait for the slot of one call (at most ``max_wait_seconds``) and record it; a
        request without a budget gets an empty slot at once. Raises
        :class:`RateBudgetSkippedError` (counted) when no slot fits the wait. The slot is
        recorded as reserved before the wait, so a concurrent caller queues behind it."""
        budget = self.budget(source, request, query_kind)
        if budget is None:
            return Slot(None)
        async with self._lock:
            now = budget.now()
            at = budget.next_slot()
            wait = at - now
            if wait > self.settings.max_wait_seconds:
                reason = "blocked" if budget.blocked_for() > 0 else "budget"
                SKIPPED.labels(source, budget.name, reason).inc()
                log.info(
                    "rate_budget.skipped",
                    source=source,
                    budget=budget.name,
                    reason=reason,
                    wait_seconds=round(wait, 2),
                )
                raise RateBudgetSkippedError(budget, reason)
            budget.record(at=at)
        WAIT_SECONDS.labels(source, budget.name).observe(max(0.0, wait))
        if wait > 0:
            await self._sleep(wait)
        return Slot(budget)

    async def after_throttle(
        self, source: str, request: str | None, query_kind: str | None, retry_after: float
    ) -> Slot:
        """The slot of a resend after the product's 429 (its ``Retry-After`` within the
        wait): with a budget, the next slot after the block; without one, after the wait."""
        if self.budget(source, request, query_kind) is None:
            await self._sleep(retry_after)
            return Slot(None)
        return await self.slot(source, request, query_kind)


def _windows(limit: SourceRateLimit) -> tuple[Window, ...]:
    return tuple(Window(w.calls, float(w.seconds)) for w in limit.windows)


_PROCESS: RateBudgets | None = None


def current() -> RateBudgets:
    """This process's budgets (one per process: the lease holder's, see the module)."""
    global _PROCESS
    if _PROCESS is None:
        _PROCESS = RateBudgets()
    return _PROCESS


def install(budgets: RateBudgets | None) -> None:
    """Replace this process's budgets (tests), or ``None`` to start afresh."""
    global _PROCESS
    _PROCESS = budgets
