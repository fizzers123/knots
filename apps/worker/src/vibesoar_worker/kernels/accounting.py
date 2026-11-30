"""Drop controls for Bronze on notebooks (NB-023): unaccounted items and stale sources.

The broker seals every item it fetched before a notebook sees it (ND3) and the intake
writes each sealed intake item's outcome into ``bronze_outcomes`` later (NB-021). Two
controls show what still goes missing:

- **Unaccounted items** (:class:`UnaccountedScanner`). A sealed ``intake`` row of
  ``bronze_events`` without an outcome ``VIBESOAR_BRONZE_ACCOUNTING_AFTER_MINUTES`` (10)
  after it was sealed is unaccounted: a Silver step lost it, a batch died between the
  seal and its transaction, or a hold has kept it for longer. Transport rejects (sealed
  metadata-only with a reason, ND3) take no outcome and are never counted, nor are
  ``testing`` rows, ``request`` and ``shadow`` rows. Each unaccounted item is counted once
  per process in ``knots_bronze_unaccounted_total{source}`` (when it first passes the
  limit); while a source has one in the last ``VIBESOAR_BRONZE_ACCOUNTING_WINDOW_HOURS``
  (24), ``/readyz`` warns ``bronze_unaccounted:<source>``. A late outcome clears the
  warning at the next scan; the counter keeps it. Scan only the sources whose intake
  kernel this process holds (``sources=``), so every source is counted by one process.
- **Stale sources** (:class:`StaleSources`). A source whose last
  ``VIBESOAR_BRONZE_ACCOUNTING_STALE_TICKS`` (3) PROD intake ticks sealed no item and made
  no successful empty fetch is ``stale``: a notebook that stopped fetching, a tick that
  never runs. ``knots_source_stale{source}`` is 1 while it is, ``/readyz`` warns
  ``source_stale:<source>``; the next tick with a successful fetch ends it. The intake
  reports every PROD tick (:meth:`StaleSources.observe`); the fetches are counted by
  :class:`CountingPort` around the intake's port wherever the kernel runs, and come back
  in the outcome's port summary (``accounting``), also through ``kernel_calls``.

Both live in the process's memory, like the intake's holds: after a restart a source
is stale again only after three quiet ticks, and items unaccounted before are counted
again once. Neither ever waits on a kernel (ND7) nor makes the worker unready. Nothing here
holds a value: source ids, counts and times only.
"""

from collections.abc import Callable, Collection
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Final

import structlog
from prometheus_client import Counter, Gauge
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_worker.kernels.host import PortFactory
from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.kernels.tick import (
    Fetched,
    JsonObject,
    TickOutcome,
    TickPort,
    TickRequest,
    TickStatus,
)

log = structlog.get_logger(__name__)

type Sessions = Callable[[], AbstractAsyncContextManager[AsyncSession]]
type Clock = Callable[[], datetime]

UNACCOUNTED_WARNING: Final = "bronze_unaccounted"
STALE_WARNING: Final = "source_stale"
SUMMARY_KEY: Final = "accounting"
"""The port summary's key for the fetch counts of a tick (:class:`CountingPort`)."""

UNACCOUNTED_TOTAL: Final = Counter(
    "knots_bronze_unaccounted_total",
    "Sealed intake items without an outcome after the limit (10 minutes), by source.",
    ["source"],
)
SOURCE_STALE: Final = Gauge(
    "knots_source_stale",
    "1 while a source's last PROD intake ticks sealed nothing and fetched nothing.",
    ["source"],
)


class AccountingSettings(BaseSettings):
    """``VIBESOAR_BRONZE_ACCOUNTING_*``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_BRONZE_ACCOUNTING_", env_file=".env", extra="ignore", frozen=True
    )

    after_minutes: int = Field(default=10, ge=1, le=1440)
    """A sealed intake item without an outcome after this long is unaccounted."""
    window_hours: int = Field(default=24, ge=1, le=24 * 31)
    """How far back an unaccounted item keeps the ``/readyz`` warning."""
    scan_seconds: float = Field(default=60.0, gt=0, le=3600)
    """How often the caller runs :meth:`UnaccountedScanner.scan`."""
    stale_ticks: int = Field(default=3, ge=1, le=1000)
    """Quiet PROD ticks in a row that make a source stale."""


_UNACCOUNTED = text(
    """
    SELECT e.source_id,
           count(*) AS unaccounted,
           count(*) FILTER (WHERE e.received_at > :counted) AS newly
      FROM bronze_events e
     WHERE e.received_at >= :window_start
       AND e.received_at < :cutoff
       AND e.step = 'intake'
       AND e.outcome IS NULL
       AND e.reason IS NULL
       AND NOT e.testing
       AND (:all_sources OR e.source_id = ANY(:sources))
       AND NOT EXISTS (
             SELECT 1 FROM bronze_outcomes o
              WHERE o.received_at = e.received_at AND o.item_id = e.id)
     GROUP BY e.source_id
    """
)


@dataclass(frozen=True)
class ScanResult:
    """One scan: per source the unaccounted items in the window, and how many of them
    passed the limit since the previous scan (counted now)."""

    unaccounted: dict[str, int] = field(default_factory=dict)
    newly: dict[str, int] = field(default_factory=dict)


class UnaccountedScanner:
    """Counts the sealed intake items that never got an outcome (system scope sessions).

    Items sealed before the previous scan's limit were counted by that scan.
    """

    def __init__(
        self,
        sessions: Sessions,
        settings: AccountingSettings | None = None,
        *,
        now: Clock | None = None,
    ) -> None:
        self._sessions = sessions
        self.settings = settings or AccountingSettings()
        self._now = now
        self._previous_scan_limit: datetime | None = None
        self._current: dict[str, int] = {}

    def __repr__(self) -> str:
        return f"UnaccountedScanner(sources={len(self._current)})"

    async def scan(self, sources: Collection[str] | None = None) -> ScanResult:
        """One scan of ``sources`` (every source when ``None``). Raises on a database
        error and keeps the last result (the warning stays as it was)."""
        async with self._sessions() as session:
            now = self._now() if self._now is not None else await _db_now(session)
            cutoff = now - timedelta(minutes=self.settings.after_minutes)
            window_start = now - timedelta(hours=self.settings.window_hours)
            counted = (
                self._previous_scan_limit if self._previous_scan_limit is not None else window_start
            )
            found = await session.execute(
                _UNACCOUNTED,
                {
                    "window_start": window_start,
                    "cutoff": cutoff,
                    "counted": max(counted, window_start),
                    "all_sources": sources is None,
                    "sources": sorted(sources) if sources is not None else [],
                },
            )
            rows = [(str(r[0]), int(r[1]), int(r[2])) for r in found]
        result = ScanResult(
            unaccounted={source: total for source, total, _ in rows if total},
            newly={source: newly for source, _, newly in rows if newly},
        )
        for source, newly in result.newly.items():
            UNACCOUNTED_TOTAL.labels(source).inc(newly)
            log.warning("bronze.unaccounted", source=source, items=newly)
        self._previous_scan_limit = (
            max(cutoff, self._previous_scan_limit)
            if self._previous_scan_limit is not None
            else cutoff
        )
        self._current = dict(result.unaccounted)
        return result

    def unaccounted(self) -> dict[str, int]:
        return dict(self._current)

    def warnings(self) -> list[str]:
        return [f"{UNACCOUNTED_WARNING}:{s}" for s in sorted(self._current) if self._current[s]]


async def _db_now(session: AsyncSession) -> datetime:
    found: datetime = (await session.execute(text("SELECT now()"))).scalar_one()
    return found


class CountingPort(TickPort):
    """Wraps the intake's port: counts the fetches that succeeded and the items they
    returned, and adds them to the port's summary under ``accounting``. Every call goes
    to the wrapped port unchanged."""

    def __init__(self, inner: TickPort) -> None:
        self.inner = inner
        self.fetches = 0
        self.items = 0

    def __repr__(self) -> str:
        return f"CountingPort({self.inner!r})"

    async def fetch(self, name: str, params: JsonObject) -> Fetched:
        fetched = await self.inner.fetch(name, params)
        self.fetches += 1
        self.items += len(fetched.items)
        return fetched

    async def advance(self, to: str) -> None:
        await self.inner.advance(to)

    async def read(self, dataset: str, source: str | None) -> list[JsonObject]:
        return await self.inner.read(dataset, source)

    async def emit_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        return await self.inner.emit_record(dataset, record, item)

    def summary(self) -> JsonObject:
        inner = self.inner.summary()
        return {**inner, SUMMARY_KEY: {"fetches": self.fetches, "items": self.items}}


def counting(factory: PortFactory) -> PortFactory:
    """A port factory whose ports are :class:`CountingPort` (for ``build_host(ports=...)``):
    the counts then come back from every tick of the intake kernel, local or remote."""

    def build(spec: KernelSpec, request: TickRequest) -> TickPort:
        return CountingPort(factory(spec, request))

    return build


def fetch_counts(outcome: TickOutcome) -> tuple[int, int]:
    """``(successful fetches, items)`` of one tick, from its port summary; ``(0, 0)`` when
    the tick did not run or the port did not count."""
    if outcome.status is TickStatus.NOT_RUN:
        return 0, 0
    found = outcome.port.get(SUMMARY_KEY)
    if not isinstance(found, dict):
        return 0, len(outcome.fetched)
    fetches, items = found.get("fetches"), found.get("items")
    return (
        fetches if isinstance(fetches, int) and not isinstance(fetches, bool) else 0,
        items if isinstance(items, int) and not isinstance(items, bool) else 0,
    )


@dataclass
class _Quiet:
    ticks: int = 0
    stale: bool = False
    changed: bool = False
    """The last tick turned the source stale, or fresh again."""


class StaleSources:
    """The quiet PROD intake ticks of each source of this process."""

    def __init__(self, settings: AccountingSettings | None = None) -> None:
        self.settings = settings or AccountingSettings()
        self._sources: dict[str, _Quiet] = {}

    def __repr__(self) -> str:
        return f"StaleSources(stale={len(self.stale())})"

    def observe(self, source_id: str, outcome: TickOutcome) -> bool:
        """One PROD intake tick of ``source_id``; returns whether the source is stale."""
        fetches, items = fetch_counts(outcome)
        return self.record(source_id, fetched=fetches > 0, items=items)

    def record(self, source_id: str, *, fetched: bool, items: int) -> bool:
        """One PROD tick: ``fetched`` when at least one fetch succeeded (also an empty
        one), ``items`` the items it sealed."""
        quiet = self._sources.setdefault(source_id, _Quiet())
        if fetched or items > 0:
            quiet.ticks = 0
        else:
            quiet.ticks += 1
        stale = quiet.ticks >= self.settings.stale_ticks
        quiet.changed = stale != quiet.stale
        if quiet.changed:
            log.warning("bronze.source_stale" if stale else "bronze.source_fresh", source=source_id)
        quiet.stale = stale
        SOURCE_STALE.labels(source_id).set(1 if stale else 0)
        return stale

    def forget(self, source_id: str) -> None:
        """A source that left this process (a stop, a lease moved)."""
        if self._sources.pop(source_id, None) is not None:
            SOURCE_STALE.labels(source_id).set(0)

    def stale(self) -> frozenset[str]:
        return frozenset(s for s, q in self._sources.items() if q.stale)

    def changed(self, source_id: str) -> bool:
        """Whether the last tick of ``source_id`` changed its state (write the page's view
        then, never on every tick)."""
        found = self._sources.get(source_id)
        return found is not None and found.changed

    def quiet_ticks(self, source_id: str) -> int:
        found = self._sources.get(source_id)
        return found.ticks if found is not None else 0

    def warnings(self) -> list[str]:
        return [f"{STALE_WARNING}:{s}" for s in sorted(self.stale())]


@dataclass
class Accounting:
    """This process's drop controls; the intake wiring installs one."""

    stale: StaleSources
    unaccounted: UnaccountedScanner | None = None

    def warnings(self) -> list[str]:
        found = self.stale.warnings()
        if self.unaccounted is not None:
            found += self.unaccounted.warnings()
        return sorted(found)


_current: Accounting | None = None


def install(accounting: Accounting | None) -> Accounting | None:
    """Make ``accounting`` this process's (for ``/readyz``); returns the previous one."""
    global _current
    previous, _current = _current, accounting
    return previous


def current() -> Accounting | None:
    return _current


def readiness_warnings() -> list[str]:
    """``bronze_unaccounted:<source>`` and ``source_stale:<source>``, from memory only."""
    found = _current
    return found.warnings() if found is not None else []


__all__ = [
    "SOURCE_STALE",
    "STALE_WARNING",
    "SUMMARY_KEY",
    "UNACCOUNTED_TOTAL",
    "UNACCOUNTED_WARNING",
    "Accounting",
    "AccountingSettings",
    "CountingPort",
    "ScanResult",
    "StaleSources",
    "UnaccountedScanner",
    "counting",
    "current",
    "fetch_counts",
    "install",
    "readiness_warnings",
]
