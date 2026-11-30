"""The Gold runtime of one worker process (ND11, NB-034).

Each capability with a PROD ``gold.ipynb`` has one long-lived kernel,
``gold:<capability>``, run by the kernel host like the Bronze kernels (NB-014): one lease,
one process, the same restart rules (two missed ticks, the memory limit, a crash, a new
version, a rollback, the daily restart). Only the process that holds the lease ticks it.

**When a Gold kernel ticks.**

- After a Silver change of one of its inputs (``notify.SilverChange``, from
  ``LISTEN knots_silver_changed`` or :meth:`GoldRuntime.silver_changed` in process),
  **debounced per capability** (``VIBESOAR_GOLD_DEBOUNCE_MS``, 200): a change while the
  capability is idle ticks at once; changes in the window after a tick start are taken
  together by one tick at the window's end. A change during a tick ticks again after it;
- every ``metadata.knots.schedule.everySeconds`` (``kernels.schedule``), so a lost
  notification costs at most one interval;
- once when the lease comes to this process, and after the listener reconnected (changes
  may have been missed).

**A tick** is ``TickRequest(schedule)`` with a :class:`~.port.GoldPort`. Only a ``done``
tick whose reads all passed is committed (``store.commit``, one transaction); a failed,
cut, lost or refused tick writes nothing, so the capability stays on its last Gold state
and only its datasets' freshness degrades (NFR-12; the capability page reads freshness from
``max(observed_at)``). A failed capability is tried again after a backoff (the poll
interval doubling up to 60 s), never in a loop. A record that fails its contract is
refused and counted, never stored, and the others of the tick are committed.

**Scheduled reads** (NB-034, NB-041). A PROD Silver notebook with a schedule names a source
whose reads have no caller once its consumers read Gold. Every interval, in the process
that holds the source's intake lease and only while the read is **open**:

- **open** means a capability whose Gold reads that source's Silver (directly, or through
  another capability's Gold) is switched to ``gold`` (``capability_switches``, the latest
  row), or is opted in for its equivalence run (``VIBESOAR_SILVER_SCHEDULE_SHADOW``, a
  comma-separated list of capabilities, empty by default). While every consumer is
  ``legacy`` a scheduled read sends nothing: the wire stays today's (the one rule);
- the intake kernel (``intake:<source>``) gets an ``inventory`` tick, whose outcome goes to
  the registered Silver sinks (the Silver notebooks' runtime, ND10), and an ``events``
  tick with a cursor: ``since`` is where the last successful events read started, less
  ``VIBESOAR_SILVER_SCHEDULE_OVERLAP_SECONDS`` (300), or ``LOOKBACK_DAYS`` (30) back for
  the first read. Its sealed items go to the Silver runtime's post-tick hook as keys
  (``SilverRuntime.after_tick``, ``events``). An event read twice in the overlap is kept
  once by the Silver store;
- **an events read another caller already made is not made again** (NB-034b). A source's
  events may have a caller of their own: Detection's poll reads Defender for Endpoint's
  alerts every 2 s with a 120 minute window, while UEBA's Gold reads the same alerts'
  Silver (``silver.endpoint_threats``). The host tells this runtime of every tick it ran
  (:meth:`KernelHost.add_observer`); the latest **PROD events read** of each intake kernel
  (:func:`prod_events_read`: ran through, counted by the intake's ``CountingPort``, at
  least one fetch, not cut, no cursor proposed; never a canary's testing tick, never this
  runtime's own read) **covers** the scheduled one when its window starts at or before the
  scheduled ``since``, it started after the cursor and within one interval
  (:func:`covers`). Then no events tick is sent: its items reached Bronze and Silver with
  that read, and the cursor moves to when it started. The inventory tick is sent as before,
  and a source without such a caller is read exactly as before;
- **the inventory only for its readers** (BD-016): the ``inventory`` tick goes out only
  while a consumer that reads a Silver dataset of the source an inventory read may make
  (any but :data:`EVENTS_DATASETS`), directly or through another capability's Gold, is on
  ``gold`` or opted in. Detection's Gold reads Defender for Endpoint's alerts and events
  only, so with Detection alone on ``gold`` the machines are not read for it;
- the attempt is one row of ``scheduled_reads`` (migration 0033): status and code of the
  latest attempt, the latest success and the cursor. The Gold consumers read it to mark a
  source degraded (``capability_data.health``), as they do today when their own read fails.
- **the cursor belongs to its instance** (AN-038, migration 0055): it moves with the
  ``instanceId`` attribute of the source's instance in force (:func:`cursor_instance`,
  ``-`` for an instance that names none). When the instance in force names another one (a
  bank switches ``taxii-cti`` from the mock world to its own server), the old cursor is no
  cursor: the next events read is a first read (``LOOKBACK_DAYS`` back), once, and moves
  the cursor to the new instance. A failed read keeps the cursor and its instance.
- **a TAXII read keeps the server's cursor** (AN-062, :func:`next_cursor`): when the
  events tick reports the server's own cursor (``sourceCursor``, the newest
  ``X-TAXII-Date-Added-Last`` of a ``taxii``-paged read), that is the cursor, not the
  worker's start: ``added_after`` follows the server's clock, less the same overlap. It
  only moves forward; a read whose header moved nothing (an empty read, no header) keeps
  it. Once only, a cursor the worker's clock wrote before AN-062 (``cursor_at`` equal to
  ``succeeded_at``) is set back ``LOOKBACK_DAYS``: the next read is a first read on the
  server's clock, so what a server whose clock runs behind added in the old gap is read
  at the upgrade (Silver keeps a version once).
- **a CTI read's counts** (AN-050, ``cti_reads``): an ``events`` poll of ``taxii-cti`` that
  failed in Bronze, delivered nothing, or has no Silver runtime here writes its
  ``cti.ingested`` right after the tick; every other one is counted by the Silver runtime,
  which also gets the tick's seal-refused counts with the delivered keys.

Logs carry capabilities, versions, dataset names, counts and codes, never a value.
"""

import asyncio
import contextlib
import re
import time
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Final, Protocol

import structlog
from knots.protocol import TickOperation
from prometheus_client import Counter
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import case, func
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from vibesoar_contracts.capability_data import CAPABILITY_CONTRACTS
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import CapabilitySwitchMode
from vibesoar_db import capability_switches as switches
from vibesoar_db import models as db
from vibesoar_db.scheduled_reads import (
    READ_SUCCEEDED,
    SCHEMA,
    STALE_INTERVALS,
    last_read,
    read_degraded,
    schema_rejected,
    source_degraded,
)
from vibesoar_layers.calls import Connect
from vibesoar_worker.capability_data import metrics
from vibesoar_worker.capability_data.catalog import (
    CombinedCatalog,
    GoldNotebook,
    Loaded,
    NotebookSource,
    SilverSchedule,
)
from vibesoar_worker.capability_data.notify import SilverChange, SilverListener
from vibesoar_worker.capability_data.port import GoldPort, InputKey, Mark, readable_sources
from vibesoar_worker.capability_data.settings import GoldSettings, Sessions
from vibesoar_worker.capability_data.store import CommitReport, commit
from vibesoar_worker.kernels.accounting import SUMMARY_KEY as COUNTS_KEY
from vibesoar_worker.kernels.host import KernelHost, PortFactory
from vibesoar_worker.kernels.schedule import Scheduled, ScheduleKind, Scheduler
from vibesoar_worker.kernels.spec import KernelCatalog, KernelKind, KernelSpec
from vibesoar_worker.kernels.tick import (
    JsonObject,
    TickOutcome,
    TickPort,
    TickRequest,
    TickStatus,
)

log = structlog.get_logger(__name__)

SCHEDULE_TICK: Final = TickRequest(TickOperation.SCHEDULE)
INVENTORY_TICK: Final = TickRequest(TickOperation.INVENTORY)
RETRY_MAX_SECONDS: Final = 60.0
NOT_HELD: Final = "not_held"
VERSION_PENDING: Final = "version_pending"
COMMIT_FAILED: Final = "commit_failed"
READ_FAILED: Final = "failed"
GATED: Final = "gated"

Clock = Callable[[], float]
Now = Callable[[], datetime]
SilverSink = Callable[[SilverSchedule, TickOutcome], Awaitable[None]]
EventsSink = Callable[[SilverSchedule, datetime, TickOutcome], Awaitable[None]]
"""Where a scheduled ``events`` read's sealed items go (default: the Silver runtime)."""

SCHEDULED_READS: Final = Counter(
    "knots_scheduled_reads_total",
    "Scheduled reads of a source (NB-041), by outcome: succeeded, failed, gated.",
    ["source", "outcome"],
)
EVENTS_COVERED: Final = Counter(
    "knots_scheduled_events_covered_total",
    "Scheduled reads whose events tick was not sent: another PROD read covered it (NB-034b).",
    ["source"],
)
INVENTORY_SKIPPED: Final = Counter(
    "knots_scheduled_inventory_skipped_total",
    "Scheduled reads whose inventory tick was not sent: no consumer on gold reads an "
    "inventory dataset of the source (BD-016).",
    ["source"],
)
TRUNCATED: Final = "truncated"
"""The port summary's flag of a read the product or the paging ceiling cut
(``connectors.notebooks.SealingPort.summary``)."""


def _utcnow() -> datetime:
    return datetime.now(UTC)


class ScheduledReadSettings(BaseSettings):
    """``VIBESOAR_SILVER_SCHEDULE_*`` (NB-041)."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_SILVER_SCHEDULE_", env_file=".env", extra="ignore", frozen=True
    )

    lookback_days: int = Field(default=30, ge=1, le=90)
    """How far back the first ``events`` read of a source starts (UEBA's window)."""
    overlap_seconds: int = Field(default=300, ge=0, le=3600)
    """How far before the last read's start the next one starts (late events)."""
    shadow: str = Field(default="", max_length=200)
    """Capabilities opted in for their equivalence run while ``legacy`` (comma-separated):
    their sources are read on schedule although nothing reads their Gold yet. Empty by
    default: never on unless an operator sets it."""

    def shadow_capabilities(self) -> frozenset[Capability]:
        names = {n.strip() for n in self.shadow.split(",") if n.strip()}
        return frozenset(c for c in Capability if c.value in names)


EVENTS_DATASETS: Final = frozenset(
    {"events", "endpoint_alerts", "endpoint_threats", "cti_indicators", "cti_reports"}
)
"""Silver datasets only an ``events`` read of a source makes (BD-016): the generic
``silver.events`` (every shipped Silver notebook emits it on its events branch only),
Defender for Endpoint's alerts and threats (``silver-defender-endpoint.ipynb``, from
``alerts``) and the CTI rows of a TAXII collection (``silver-taxii-cti.ipynb``, AN-032: a
collection has no inventory, its intake answers an ``inventory`` tick with nothing). A
Gold input of any other Silver dataset needs the source's ``inventory`` read too, so a
dataset not named here keeps both ticks of the schedule, as before."""


def consumers_of(
    source: str, notebooks: Iterable[GoldNotebook], *, inventory: bool = False
) -> frozenset[Capability]:
    """The capabilities whose Gold reads ``source``'s Silver: directly (a Silver input of
    that source, or without a source when the capability may read it from there), or
    through another capability's Gold they read. With ``inventory``, only those that read a
    dataset of the source an inventory read may make (not one of :data:`EVENTS_DATASETS`):
    the consumers the schedule's ``inventory`` tick is for (BD-016)."""
    gold = list(notebooks)
    found: set[Capability] = set()
    for notebook in gold:
        for given in notebook.meta.inputs:
            if not given.dataset.startswith("silver."):
                continue
            name = given.dataset.removeprefix("silver.")
            if inventory and name in EVENTS_DATASETS:
                continue
            if given.source == source or (
                given.source is None and source in readable_sources(notebook.capability, name)
            ):
                found.add(notebook.capability)
    grown = True
    while grown:
        grown = False
        for notebook in gold:
            if notebook.capability in found:
                continue
            reads = {
                i.dataset.split(".")[1]
                for i in notebook.meta.inputs
                if i.dataset.startswith("gold.")
            }
            if any(c.value in reads for c in found):
                found.add(notebook.capability)
                grown = True
    return frozenset(found)


def opted_in_readers(source: str, opted_in: frozenset[Capability]) -> frozenset[Capability]:
    """The opted-in capabilities (``VIBESOAR_SILVER_SCHEDULE_SHADOW``) whose contract reads
    ``source``'s Silver (a home source or a Silver input). A capability's first Gold
    version is only in TEST, so no PROD Gold names the source yet, and the candidate's
    equivalence run (the promotion gate's ``equivalence``) needs the read."""
    found: set[Capability] = set()
    for capability in opted_in:
        contract = CAPABILITY_CONTRACTS.get(capability)
        if contract is None:
            continue
        if source in contract.home_sources or any(
            i.source == source for i in contract.silver_inputs
        ):
            found.add(capability)
    return frozenset(found)


@dataclass(frozen=True)
class EventsRead:
    """A PROD ``events`` read of an intake kernel (NB-034b): when it started and where its
    window began. Times only, never an item."""

    started_at: datetime
    since: datetime


def prod_events_read(
    spec: KernelSpec, request: TickRequest, outcome: TickOutcome, now: datetime
) -> EventsRead | None:
    """The PROD events read of one tick the host ran, or ``None``. Only an ``events`` tick
    of an intake kernel that ran through, whose port counted at least one fetch (the
    intake's ``CountingPort``, local or through ``kernel_calls``: a canary's testing tick is
    not counted), that the product did not cut and that proposed no cursor (the intake may
    refuse it, ``cursor_ahead``). It started ``outcome.seconds`` before ``now``."""
    if spec.kind is not KernelKind.INTAKE or request.operation is not TickOperation.EVENTS:
        return None
    if outcome.status is not TickStatus.DONE or outcome.advanced is not None:
        return None
    counts = outcome.port.get(COUNTS_KEY)
    if not isinstance(counts, dict):
        return None
    fetches = counts.get("fetches")
    if not isinstance(fetches, int) or isinstance(fetches, bool) or fetches < 1:
        return None
    if outcome.port.get(TRUNCATED) is True or request.since is None:
        return None
    try:
        since = datetime.fromisoformat(request.since)
    except ValueError:
        return None
    if since.tzinfo is None:
        return None
    return EventsRead(started_at=now - timedelta(seconds=outcome.seconds), since=since)


def covers(
    read: EventsRead,
    *,
    since: datetime,
    cursor: datetime,
    started: datetime,
    every_seconds: int,
) -> bool:
    """Whether ``read`` already read what a scheduled events read from ``since`` would:
    its window starts at or before ``since``, it started after ``cursor`` (it moves the
    cursor) and at most one interval before ``started`` (a caller that stopped no longer
    covers: the schedule reads again, from the cursor that read left)."""
    return (
        read.since <= since
        and read.started_at > cursor
        and started - read.started_at <= timedelta(seconds=every_seconds)
    )


class ReadGate(Protocol):
    async def open(self, consumers: frozenset[Capability]) -> bool:
        """Whether a scheduled read for these consumers may send anything now."""
        ...


@dataclass
class SwitchGate:
    """Open while one of the consumers is switched to ``gold`` (the latest row of
    ``capability_switches``) or opted in for its equivalence run; closed otherwise, and
    closed when the switches cannot be read (fail closed: nothing is sent). A gold row
    counts only with its own record (NB-080, vibesoar_db)."""

    sessions: Sessions
    opted_in: frozenset[Capability] = frozenset()

    async def open(self, consumers: frozenset[Capability]) -> bool:
        if not consumers:
            return False
        if consumers & self.opted_in:
            return True
        async with self.sessions() as session, session.begin():
            for capability in sorted(consumers):
                if await switches.switch_mode(session, capability) is CapabilitySwitchMode.GOLD:
                    return True
        return False


NO_INSTANCE: Final = "-"
"""The cursor instance of a source whose instance names no ``instanceId`` (migration 0055)."""
_INSTANCE: Final = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")


def cursor_instance(source: str) -> str:
    """The instance a cursor of ``source`` belongs to (AN-038): the ``instanceId`` attribute
    of its instance in the ``connectors`` version in force, else :data:`NO_INSTANCE` (no
    version, no instance, or one that names none: every source but ``taxii-cti`` today)."""
    from vibesoar_worker.connectors.instances import connectors_in_force

    compiled = connectors_in_force()
    found = None if compiled is None else compiled.instance(source)
    named = "" if found is None else found.attributes.get("instanceId", "").strip()
    return named if _INSTANCE.fullmatch(named) else NO_INSTANCE


def next_cursor(
    previous: db.ScheduledRead | None,
    kept: datetime | None,
    started: datetime,
    port: JsonObject,
    *,
    restart: datetime,
) -> datetime | None:
    """Where a successful events read moves the cursor (``None``: it stays), AN-062.

    ``kept`` is the cursor the read started from (``None`` for a first read). A tick whose
    port reports no server cursor (every source but a ``taxii``-paged one) moves it to
    ``started``, as before. A ``taxii`` read moves it to the server's cursor and never
    back; a read whose header moved nothing keeps it. Once only, a cursor of the worker's
    clock (written before AN-062) goes back to ``restart`` (``LOOKBACK_DAYS`` back), so
    the next read is a first read on the server's clock."""
    from vibesoar_worker.connectors.notebooks import SOURCE_CURSOR

    if SOURCE_CURSOR not in port:
        return started
    if kept is not None and _worker_clock(previous):
        return restart
    raw = port[SOURCE_CURSOR]
    try:
        moved = datetime.fromisoformat(raw) if isinstance(raw, str) else None
    except ValueError:
        moved = None
    if moved is None or moved.tzinfo is None:
        return None
    return moved if kept is None or moved > kept else None


def _worker_clock(previous: db.ScheduledRead | None) -> bool:
    """Whether the stored cursor is the start of the read that wrote it (the rule before
    AN-062), not a server's cursor."""
    return previous is not None and previous.cursor_at == previous.succeeded_at


async def record_read(
    sessions: Sessions,
    schedule: SilverSchedule,
    started_at: datetime,
    code: str | None,
    cursor_at: datetime | None,
    *,
    cursor_instance_id: str = NO_INSTANCE,
) -> None:
    """One attempt into ``scheduled_reads``: failed with ``code``, or succeeded; the cursor
    moves only with a successful events read, and with it the instance it was read from
    (``cursor_instance_id``, AN-038)."""
    table = db.ScheduledRead.__table__
    status = READ_SUCCEEDED if code is None else READ_FAILED
    statement = insert(db.ScheduledRead).values(
        source_id=schedule.source,
        every_seconds=schedule.every_seconds,
        started_at=started_at,
        status=status,
        code=code,
        succeeded_at=started_at if code is None else None,
        cursor_at=cursor_at,
        cursor_instance_id=cursor_instance_id,
    )
    excluded = statement.excluded
    statement = statement.on_conflict_do_update(
        index_elements=[table.c.source_id],
        set_={
            "every_seconds": excluded.every_seconds,
            "started_at": excluded.started_at,
            "status": excluded.status,
            "code": excluded.code,
            "succeeded_at": func.coalesce(excluded.succeeded_at, table.c.succeeded_at),
            "cursor_at": func.coalesce(excluded.cursor_at, table.c.cursor_at),
            "cursor_instance_id": case(
                (excluded.cursor_at.is_not(None), excluded.cursor_instance_id),
                else_=table.c.cursor_instance_id,
            ),
            "updated_at": func.now(),
        },
    )
    async with sessions() as session, session.begin():
        await session.execute(statement)


async def silver_events(
    schedule: SilverSchedule, observed_at: datetime, outcome: TickOutcome
) -> None:
    """The default :data:`EventsSink`: the sealed items of a scheduled events read, as keys,
    to this process's Silver runtime (``SilverRuntime.after_tick``); nothing without one.
    The read's counts name the refused items (AN-050)."""
    from vibesoar_worker.silver_records import runtime as silver
    from vibesoar_worker.silver_records.readback import keys_of_summary, refused_of_summary

    found = silver.current()
    if found is None:
        return
    keys = keys_of_summary(outcome.port)
    if keys:
        sealed_refused = refused_of_summary(outcome.port)
        found.after_tick(
            schedule.source, "events", observed_at, unread=keys, sealed_refused=sealed_refused
        )


def consumer_sessions() -> Sessions | None:
    """What a Gold consumer of this process reads (NB-041): the system scope sessions of
    this process's Gold runtime, or ``None`` where none runs
    (``VIBESOAR_CONNECTOR_SOURCE=content``, the default): a consumer then stays on today's
    reads without asking the database anything."""
    from vibesoar_worker.connectors import notebooks

    runtime = notebooks.current()
    gold = runtime.gold if runtime is not None else None
    return gold.sessions if gold is not None else None


async def switch_mode(sessions: Sessions, capability: Capability) -> CapabilitySwitchMode:
    """The capability's switch: the latest row of ``capability_switches``, ``gold`` only
    with its own ``capability.switched`` record (NB-080); none is ``legacy``."""
    async with sessions() as session, session.begin():
        return await switches.switch_mode(session, capability)


def _code(outcome: TickOutcome) -> str | None:
    """``None`` for a tick that ran through, else why not (a code, never a value)."""
    if outcome.status is TickStatus.DONE:
        return None
    if outcome.error is not None:
        return outcome.error.code
    if outcome.code is not None:
        return outcome.code.value
    return "tick_failed"


class GoldTickStatus(StrEnum):
    WRITTEN = "written"
    """The tick ran through and its records are committed (possibly none changed)."""
    FAILED = "failed"
    """Nothing written: see ``code``. The capability keeps its last Gold state."""
    NOT_RUN = "not_run"
    """Not this process's kernel, or the kernel's version is about to change."""


@dataclass(frozen=True)
class GoldTickResult:
    """One Gold tick: counts and codes only."""

    capability: Capability
    version: int
    status: GoldTickStatus
    code: str | None = None
    report: CommitReport | None = None
    refused: int = 0
    records_read: int = 0
    changed_at: float | None = None
    """The runtime's clock when the first change this tick took was seen."""
    bootstrap: bool = False
    """The tick read a bootstrap chunk of an input that reads ``changes`` (ND11a)."""
    more: bool = False
    """A ``changes`` input had more to read: the next tick follows (a chunk, ND11a)."""
    started_at: float | None = None
    """When the tick started: it reads every Silver commit before this time."""
    committed_at: float | None = None


Observer = Callable[[GoldTickResult], None]


@dataclass
class GoldState:
    """One capability's Gold kernel as this runtime sees it."""

    notebook: GoldNotebook
    wake: asyncio.Event = field(default_factory=asyncio.Event)
    dirty: bool = False
    pending_since: float | None = None
    last_start: float | None = None
    held: bool = False
    ticks: int = 0
    failures: int = 0
    last_failure: str | None = None
    last_success_at: datetime | None = None
    retry_at: float | None = None
    task: asyncio.Task[None] | None = None
    marks: dict[InputKey, Mark] = field(default_factory=dict)
    """The watermarks of the inputs that read ``changes``, after the last committed tick.
    Empty after a start, a new version or a lease that came here: those inputs bootstrap."""

    @property
    def capability(self) -> Capability:
        return self.notebook.capability


class GoldRuntime:
    """The Gold kernels of this process, on a host built with :meth:`catalog` and
    :meth:`ports`. Start with :meth:`start` once the host runs; end with :meth:`aclose`.

    ``_events_reads`` maps an intake kernel id to its latest PROD events read by another
    caller (NB-034b); ``_own`` holds this runtime's scheduled events ticks in flight, by
    identity: never a cover."""

    def __init__(
        self,
        source: NotebookSource,
        sessions: Sessions,
        *,
        settings: GoldSettings | None = None,
        clock: Clock = time.monotonic,
        now: Now = _utcnow,
        observe: Observer | None = None,
        silver_sinks: Iterable[SilverSink] = (),
        read_gate: ReadGate | None = None,
        reads: ScheduledReadSettings | None = None,
        events_sink: EventsSink = silver_events,
    ) -> None:
        self.settings = settings or GoldSettings()
        self.reads = reads or ScheduledReadSettings()
        self._gate: ReadGate = read_gate or SwitchGate(sessions, self.reads.shadow_capabilities())
        self._events_sink = events_sink
        self._source = source
        self._sessions = sessions
        self._clock = clock
        self._now = now
        self._observe = observe
        self._sinks = list(silver_sinks)
        self._catalog: CombinedCatalog | None = None
        self._host: KernelHost | None = None
        self._states: dict[str, GoldState] = {}
        self._silver: dict[str, SilverSchedule] = {}
        self._events_reads: dict[str, EventsRead] = {}
        self._own: dict[int, TickRequest] = {}
        self.scheduler = Scheduler(self._scheduled, clock=clock)
        self._listener: SilverListener | None = None
        self._supervisor: asyncio.Task[None] | None = None
        self._closing = False

    @property
    def sessions(self) -> Sessions:
        """The runtime's system scope sessions: what a Gold consumer of this process reads
        Gold, the switches and ``scheduled_reads`` with (NB-041)."""
        return self._sessions

    async def prod_notebooks(self) -> tuple[GoldNotebook, ...]:
        """The Gold notebooks PROD runs now, from this runtime's source (the PROD flow
        versions read at their commit, hash checked): what a Gold canary runs (NB-037)."""
        return (await self._source.load()).gold

    def catalog(self, inner: KernelCatalog | None) -> CombinedCatalog:
        """The host's catalog: ``inner``'s kernels plus the Gold kernels."""
        self._catalog = CombinedCatalog(inner, self._source)
        return self._catalog

    def ports(self, inner: PortFactory) -> PortFactory:
        """The host's port factory: ``inner`` for every other kind; for a Gold kernel ticked
        through ``kernel_calls`` from another process, a port that validates and counts but
        never stores (only this runtime commits Gold, after its own ticks)."""

        def factory(spec: KernelSpec, request: TickRequest) -> TickPort:
            if spec.kind is not KernelKind.GOLD:
                return inner(spec, request)
            state = self._states.get(spec.kernel_id)
            if state is None or state.notebook.version != spec.version:
                return TickPort()
            return self._port(state.notebook, store=False, marks=state.marks)

        return factory

    def add_silver_sink(self, sink: SilverSink) -> None:
        self._sinks.append(sink)

    async def start(self, host: KernelHost, *, connect: Connect | None = None) -> None:
        """Begin on ``host``: read the catalog, listen for Silver changes (with
        ``connect``), run the schedule and the supervisor."""
        self._host = host
        host.add_observer(self._observed)
        await self.refresh()
        if connect is not None:
            self._listener = SilverListener(connect, self.silver_changed)
            await self._listener.start()
        await self.scheduler.start()
        self._supervisor = asyncio.create_task(self._supervise(), name="gold-runtime")

    async def aclose(self) -> None:
        self._closing = True
        supervisor, self._supervisor = self._supervisor, None
        if supervisor is not None:
            supervisor.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await supervisor
        if self._listener is not None:
            await self._listener.stop()
        await self.scheduler.aclose()
        for state in list(self._states.values()):
            await self._stop(state)
        self._states.clear()

    async def wait_listening(self, seconds: float) -> bool:
        return self._listener is not None and await self._listener.wait_connected(seconds)

    async def refresh(self) -> None:
        """Apply the newest catalog read (the host's poll makes it; without a combined
        catalog this reads the source itself), the schedule and the leases held here. When
        the source cannot be read, the last read keeps running."""
        if self._catalog is not None:
            loaded = self._catalog.loaded
        else:
            try:
                loaded = await self._source.load()
            except Exception as error:
                log.warning("gold.catalog_failed", error=type(error).__name__)
                return
        await self._apply(loaded)
        self._leases()

    async def _apply(self, loaded: Loaded) -> None:
        wanted = {g.kernel_id: g for g in loaded.gold}
        for kernel_id, gone in list(self._states.items()):
            if kernel_id not in wanted:
                await self._stop(gone)
                del self._states[kernel_id]
        for kernel_id, notebook in wanted.items():
            state = self._states.get(kernel_id)
            if state is None:
                fresh = GoldState(notebook=notebook)
                self._states[kernel_id] = fresh
                fresh.task = asyncio.create_task(self._run(fresh), name=f"gold:{kernel_id}")
            elif state.notebook.spec.sha256 != notebook.spec.sha256 or (
                state.notebook.version != notebook.version
            ):
                state.notebook = notebook
                self._bootstrap(state)
        self._silver = {s.scheduled().key: s for s in loaded.silver}
        entries: list[Scheduled] = [s.scheduled() for s in self._silver.values()]
        entries.extend(e for g in wanted.values() if (e := g.scheduled()) is not None)
        self.scheduler.set(entries)

    def _leases(self) -> None:
        host = self._host
        held = set(host.held()) if host is not None else set()
        now = self._clock()
        for kernel_id, state in self._states.items():
            mine = kernel_id in held
            if mine and not state.held:
                self._bootstrap(state)
            state.held = mine
            if mine and state.retry_at is not None and now >= state.retry_at:
                state.retry_at = None
                self._due(state)

    def _bootstrap(self, state: GoldState) -> None:
        """Forget the ``changes`` watermarks and tick: the inputs bootstrap and Gold is
        recomputed. For a new version, and once when the lease comes here, since another
        holder may have written meanwhile."""
        state.marks.clear()
        self._due(state)

    async def _stop(self, state: GoldState) -> None:
        task, state.task = state.task, None
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    async def _supervise(self) -> None:
        """Refresh every poll; a failed refresh is logged, and the next poll tries again."""
        while True:
            await asyncio.sleep(self.settings.poll_seconds)
            try:
                await self.refresh()
            except Exception as error:
                log.warning("gold.refresh_failed", error=type(error).__name__)

    def silver_changed(self, change: SilverChange | None) -> None:
        """A Silver commit (``None``: anything may have changed). Never waits or raises."""
        for state in self._states.values():
            if change is None or state.notebook.covers(change.ref, change.source):
                self._due(state)

    def _observed(self, spec: KernelSpec, request: TickRequest, outcome: TickOutcome) -> None:
        """The host's observer: keep the latest PROD events read of each intake kernel.
        Never waits or raises (the host also catches)."""
        if self._own.get(id(request)) is request:
            return
        found = prod_events_read(spec, request, outcome, self._now())
        if found is None:
            return
        latest = self._events_reads.get(spec.kernel_id)
        if latest is None or found.started_at > latest.started_at:
            self._events_reads[spec.kernel_id] = found

    def events_read(self, source: str) -> EventsRead | None:
        """The latest PROD events read of ``source`` this runtime saw (status, tests)."""
        return self._events_reads.get(f"intake:{source}")

    def _due(self, state: GoldState) -> None:
        state.dirty = True
        if state.pending_since is None:
            state.pending_since = self._clock()
        state.wake.set()

    async def _scheduled(self, scheduled: Scheduled) -> None:
        """A due schedule entry. Only the holder of the intake lease ticks a Silver schedule,
        and it reads the inventory only for a consumer of an inventory dataset (BD-016)."""
        if scheduled.kind is ScheduleKind.GOLD:
            state = self._states.get(scheduled.key)
            if state is not None:
                self._due(state)
            return
        silver = self._silver.get(scheduled.key)
        host = self._host
        if silver is None or host is None or silver.intake_kernel not in host.held():
            return
        notebooks = [s.notebook for s in self._states.values()]
        opted_in = opted_in_readers(silver.source, self.reads.shadow_capabilities())
        consumers = consumers_of(silver.source, notebooks) | opted_in
        stocked = consumers_of(silver.source, notebooks, inventory=True) | opted_in
        opened = await self._open(silver, consumers)
        if not opened:
            SCHEDULED_READS.labels(silver.source, GATED).inc()
            return
        inventory = stocked == consumers or await self._open(silver, stocked)
        await self._read(host, silver, inventory=inventory)

    async def _open(self, silver: SilverSchedule, consumers: frozenset[Capability]) -> bool:
        """Fail closed: a gate that cannot answer sends nothing."""
        try:
            return await self._gate.open(consumers)
        except Exception as error:
            log.warning("gold.read_gate_failed", source=silver.source, error=type(error).__name__)
            return False

    async def _read(self, host: KernelHost, silver: SilverSchedule, *, inventory: bool) -> None:
        """One scheduled read of ``silver``'s source: inventory (only with ``inventory``),
        then events with the cursor; the attempt into ``scheduled_reads``.

        Without the last read's state there is no cursor and no record: the source is read
        next time. Another instance's cursor (AN-038) makes this read the new instance's
        first. A window another caller read already is not read again: its items are in
        Bronze and Silver already."""
        started = self._now()
        try:
            previous = await last_read(self._sessions, silver.source)
        except (SQLAlchemyError, OSError):
            log.warning(
                "gold.scheduled_read_failed", source=silver.source, code="state_unavailable"
            )
            SCHEDULED_READS.labels(silver.source, READ_FAILED).inc()
            return
        inventory_code = await self._inventory(host, silver) if inventory else None
        if not inventory:
            INVENTORY_SKIPPED.labels(silver.source).inc()
        instance = cursor_instance(silver.source)
        cursor = previous.cursor_at if previous is not None else None
        if cursor is not None and previous is not None and previous.cursor_instance_id != instance:
            log.info("gold.scheduled_read_instance_changed", source=silver.source)
            cursor = None
        kept = cursor
        if cursor is None:
            cursor = started - timedelta(days=self.reads.lookback_days)
        since = cursor - timedelta(seconds=self.reads.overlap_seconds)
        covered = self._events_reads.get(silver.intake_kernel)
        events_code: str | None
        cursor_at: datetime | None
        if covered is not None and covers(
            covered, since=since, cursor=cursor, started=started, every_seconds=silver.every_seconds
        ):
            EVENTS_COVERED.labels(silver.source).inc()
            events_code, cursor_at = None, covered.started_at
        else:
            events_code, events = await self._events(host, silver, started, since)
            restart = started - timedelta(days=self.reads.lookback_days)
            cursor_at = (
                next_cursor(previous, kept, started, events.port, restart=restart)
                if events_code is None
                else None
            )
        code = inventory_code or events_code
        try:
            await record_read(
                self._sessions, silver, started, code, cursor_at, cursor_instance_id=instance
            )
        except (SQLAlchemyError, OSError) as error:
            log.warning(
                "gold.scheduled_read_unrecorded", source=silver.source, error=type(error).__name__
            )
        SCHEDULED_READS.labels(silver.source, READ_SUCCEEDED if code is None else READ_FAILED).inc()

    async def _inventory(self, host: KernelHost, silver: SilverSchedule) -> str | None:
        """The scheduled ``inventory`` tick, its outcome to the Silver sinks; its code,
        ``None`` when it ran through. A failing sink never stops the schedule."""
        outcome = await host.tick(silver.intake_kernel, INVENTORY_TICK)
        code = _code(outcome)
        if code is not None:
            log.warning("gold.silver_tick_failed", source=silver.source, code=code)
        for sink in self._sinks:
            try:
                await sink(silver, outcome)
            except Exception as error:
                log.warning(
                    "gold.silver_sink_failed", source=silver.source, error=type(error).__name__
                )
        return code

    async def _events(
        self, host: KernelHost, silver: SilverSchedule, started: datetime, since: datetime
    ) -> tuple[str | None, TickOutcome]:
        """The scheduled ``events`` tick from ``since``, its items to the events sink; its
        code (``None`` when it ran through) and its outcome. When the sink fails, the read
        still happened: Silver catches up next time."""
        request = TickRequest(TickOperation.EVENTS, since=since.isoformat())
        self._own[id(request)] = request
        try:
            events = await host.tick(silver.intake_kernel, request)
        finally:
            del self._own[id(request)]
        events_code = _code(events)
        if events_code is None:
            try:
                await self._events_sink(silver, started, events)
            except Exception as error:
                log.warning(
                    "gold.silver_sink_failed", source=silver.source, error=type(error).__name__
                )
        else:
            log.warning("gold.silver_tick_failed", source=silver.source, code=events_code)
        await self._count_cti_read(silver, started, events, events_code)
        return events_code, events

    async def _count_cti_read(
        self,
        silver: SilverSchedule,
        started: datetime,
        events: TickOutcome,
        events_code: str | None,
    ) -> None:
        """AN-050: a CTI read that failed or delivered nothing is counted here, never by
        Silver. The counts never stop the schedule."""
        from vibesoar_worker.cti_reads import after_events_read

        try:
            await after_events_read(self._sessions, silver, started, events, events_code)
        except Exception as error:
            log.warning(
                "gold.cti_read_unrecorded", source=silver.source, error=type(error).__name__
            )

    async def _run(self, state: GoldState) -> None:
        """The capability's tick loop: an error in a tick is a failed tick, never the end
        of the capability's task."""
        while True:
            await state.wake.wait()
            state.wake.clear()
            if not state.dirty:
                continue
            if state.last_start is not None:
                wait = state.last_start + self.settings.debounce_seconds - self._clock()
                if wait > 0:
                    await asyncio.sleep(wait)
            state.dirty = False
            changed_at, state.pending_since = state.pending_since, None
            try:
                result = await self._tick(state, changed_at)
            except Exception as error:
                log.warning(
                    "gold.tick_error", capability=state.capability.value, error=type(error).__name__
                )
                result = self._failed(state, "tick_error", None, changed_at)
            if self._observe is not None:
                with contextlib.suppress(Exception):
                    self._observe(result)

    def _port(
        self, notebook: GoldNotebook, *, store: bool, marks: dict[InputKey, Mark]
    ) -> GoldPort:
        return GoldPort(
            capability=notebook.capability,
            notebook_id=notebook.spec.notebook_id,
            version=notebook.version,
            meta=notebook.meta,
            sessions=self._sessions,
            max_input_records=self.settings.max_input_records,
            store=store,
            marks=dict(marks),
            chunk_records=self.settings.chunk_records,
            now=self._now,
        )

    async def tick_now(self, capability: Capability) -> GoldTickResult:
        """One tick of ``capability`` at once, outside the debounce (operators, tests)."""
        state = self._states.get(f"gold:{capability.value}")
        if state is None:
            msg = "no Gold notebook of this capability runs here"
            raise LookupError(msg)
        changed_at, state.pending_since = state.pending_since, None
        state.dirty = False
        return await self._tick(state, changed_at)

    async def _tick(self, state: GoldState, changed_at: float | None) -> GoldTickResult:
        """One tick of the held kernel. A kernel not yet at this version is retried after
        the host's next poll replaces it; when the host replaced the kernel right before
        the tick (a promotion or a rollback), its records belong to another version, so
        none is committed. A tick with more to read is due again at once: the next
        bootstrap chunk, or the rest of a full chunk."""
        notebook = state.notebook
        host = self._host
        kernel_id = notebook.kernel_id
        if host is None or kernel_id not in host.held():
            return GoldTickResult(
                notebook.capability, notebook.version, GoldTickStatus.NOT_RUN, NOT_HELD
            )
        running = host.status(kernel_id)
        if running is None or running.version != notebook.version:
            state.retry_at = self._clock()
            return GoldTickResult(
                notebook.capability, notebook.version, GoldTickStatus.NOT_RUN, VERSION_PENDING
            )
        port = self._port(notebook, store=True, marks=state.marks)
        state.last_start = self._clock()
        state.ticks += 1
        outcome = await host.tick(
            kernel_id, SCHEDULE_TICK, timeout=self.settings.tick_timeout_seconds, port=port
        )
        after = host.status(kernel_id)
        if after is None or after.version != notebook.version:
            state.retry_at = self._clock()
            return GoldTickResult(
                notebook.capability, notebook.version, GoldTickStatus.NOT_RUN, VERSION_PENDING
            )
        if outcome.status is not TickStatus.DONE or port.failed is not None:
            code = port.failed
            if code is None and outcome.error is not None:
                code = outcome.error.code
            if code is None and outcome.code is not None:
                code = outcome.code.value
            return self._failed(state, code or "tick_failed", port, changed_at)
        try:
            report = await commit(self._sessions, port, notebook_sha256=notebook.spec.sha256)
        except (SQLAlchemyError, OSError) as error:
            log.warning(
                "gold.commit_failed", capability=state.capability.value, error=type(error).__name__
            )
            return self._failed(state, COMMIT_FAILED, port, changed_at)
        committed = self._clock()
        capability = state.capability.value
        state.marks.update(port.proposed)
        if port.more:
            self._due(state)
        state.failures, state.last_failure, state.retry_at = 0, None, None
        state.last_success_at = self._now()
        metrics.TICKS.labels(capability, GoldTickStatus.WRITTEN.value).inc()
        metrics.LAST_SUCCESS.labels(capability).set(state.last_success_at.timestamp())
        if changed_at is not None:
            metrics.LAG.labels(capability).observe(max(0.0, committed - changed_at))
        for dataset, (inserted, updated, unchanged) in report.by_dataset.items():
            for outcome_name, count in (
                ("inserted", inserted),
                ("updated", updated),
                ("unchanged", unchanged),
            ):
                if count:
                    metrics.RECORDS.labels(capability, dataset, outcome_name).inc(count)
        return GoldTickResult(
            notebook.capability,
            notebook.version,
            GoldTickStatus.WRITTEN,
            report=report,
            refused=sum(port.refused.values()),
            records_read=port.records_read,
            changed_at=changed_at,
            bootstrap=port.bootstrap,
            more=port.more,
            started_at=state.last_start,
            committed_at=committed,
        )

    def _failed(
        self, state: GoldState, code: str, port: GoldPort | None, changed_at: float | None
    ) -> GoldTickResult:
        state.failures += 1
        state.last_failure = code
        wait = min(
            self.settings.poll_seconds * (1 << min(state.failures - 1, 10)), RETRY_MAX_SECONDS
        )
        state.retry_at = self._clock() + wait
        metrics.TICKS.labels(state.capability.value, GoldTickStatus.FAILED.value).inc()
        log.warning(
            "gold.tick_failed",
            capability=state.capability.value,
            version=state.notebook.version,
            code=code,
            failures=state.failures,
        )
        return GoldTickResult(
            state.capability,
            state.notebook.version,
            GoldTickStatus.FAILED,
            code,
            refused=0 if port is None else sum(port.refused.values()),
            records_read=0 if port is None else port.records_read,
            changed_at=changed_at,
        )

    def state(self, capability: Capability) -> GoldState | None:
        return self._states.get(f"gold:{capability.value}")

    def readiness_warnings(self) -> list[str]:
        """``gold_failing:<capability>`` for a held capability whose last tick failed; never
        makes the worker unready (its Gold stays readable, only less fresh)."""
        return [
            f"gold_failing:{s.capability.value}"
            for _, s in sorted(self._states.items())
            if s.held and s.last_failure is not None
        ]


__all__ = [
    "EVENTS_COVERED",
    "EVENTS_DATASETS",
    "INVENTORY_SKIPPED",
    "NO_INSTANCE",
    "SCHEDULED_READS",
    "SCHEMA",
    "STALE_INTERVALS",
    "EventsRead",
    "EventsSink",
    "GoldRuntime",
    "GoldState",
    "GoldTickResult",
    "GoldTickStatus",
    "Observer",
    "ReadGate",
    "ScheduledReadSettings",
    "SilverSink",
    "SwitchGate",
    "consumer_sessions",
    "consumers_of",
    "covers",
    "cursor_instance",
    "last_read",
    "next_cursor",
    "opted_in_readers",
    "prod_events_read",
    "read_degraded",
    "record_read",
    "schema_rejected",
    "silver_events",
    "source_degraded",
    "switch_mode",
]
