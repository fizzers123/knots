"""Signal intake: read each source, normalise, validate, store, count, correlate.

```
source ─► fetch_events(cursor) ─► per item: ConnectorEvent ─► size, depth ─► normaliser
 (own timeout,      │                 (transport_schema)        (oversize,     (per source,
  circuit breaker)  │                                            too_deep)      KN-014: flow)
                    └─ outage: error metric, poll lag grows                        │
            SignalRecord ─► Signal (contract) ─► store: new │ re-read │ duplicate (counted)
                                                      ▼
                     detection.SignalCorrelator: suppressed │ false_positive │ correlated │ new
```

- **Isolation:** sources are read concurrently, each with its own timeout and circuit
  breaker and a broad ``except``: an unreachable, hanging or broken source shows as errors
  and growing poll lag for that source only (NFR-12).
- **Nothing is skipped:** the cursor of each source (publication time of the last item read
  and the ids processed at exactly that time) lives in ``signal_source_cursors`` and is
  saved in the transaction that stores the batch. It is never moved forward without the
  items before it having been processed, so after an outage, a restart or a poison item
  the intake pages through the gap, ``max_batch`` items per poll, and the lag shows it.
  Only a source never read before starts ``lookback_minutes`` back.
- **A failed flow run holds the batch** (LR-7): when the source's flow cannot process
  the batch as a whole (sandbox unavailable, ``fd_budget``, hash mismatch, timeout, the
  kernel died, an exception in the notebook), the normaliser raises :class:`BatchHeld`.
  Nothing is stored, the cursor stays where it is and the batch is read again after a
  backoff (:class:`SourceHold`); ``vibesoar_signals_source_held_seconds`` alerts. A
  batch that keeps failing on its content is halved until the one item that breaks the
  flow is found; only that item is then rejected (``normaliser_error``, counted in
  ``vibesoar_signals_quarantined_total``). Per-item rejections are unchanged.
- **Per item:** every fetched item is validated on its own; a broken one is rejected and
  counted (``transport_schema``, ``oversize``, ``too_deep``, ...) and the others go on. A
  malformed item never reaches a work item: only stored signals are correlated.
- **Canary signals** (LIVE L9, security review LR-1): ``Signal.testing`` is set here and
  only here, by ``vibesoar_policy.testing.classify_signal``, never by a normaliser or
  flow. A signal is ``testing`` only when a canary run **registered** its id before it
  injected (``canary_runs.registered_signal_ids``, looked up per batch) and every entity
  it names is one of that run's declared canary entities. A signal that merely *looks*
  like a canary (a ``canary-`` host, a reserved address) without a registration is
  **real**: it escalates like any other, ``signals.integrity_reason`` is set to
  ``canary_impersonation``, ``vibesoar_signals_canary_impersonation_total`` counts it and
  one ``signal.canary_impersonation`` event (audit record, and a system note on the work
  item it opened or joined) flags the possible tampering. Canary signals are left out of
  the business metrics (received, correlated, lag); detection keeps them apart from real
  work items.
- **Health for canaries** (LR-4): :meth:`SignalIntake.read_problem` tells the canary
  runner whether a source's reads failed or its breaker is open, so a canary that fails
  during an outage is an ``error``, never a reason to degrade a flow.
- **Bronze** (ADR 0019, LAYERS L4 to L6, LY-011): the transaction that stores a batch's
  signals, counters and cursor also writes the batch's committed items to Bronze
  (:class:`vibesoar_layers.bronze.BronzeWriter`): every item that passed the transport
  boundary, with its outcome (``emitted``, ``ignored``, ``rejected`` with its reason,
  ``duplicate``), the flow version that decided it or ``builtin``, and ``testing`` from
  the canary classification. Never the transport rejects (``transport_schema``,
  ``too_deep``, ``oversize``), never ``portal``, never a held batch (nothing of it is
  committed). The write runs in a **savepoint**: whatever goes wrong in it is rolled back
  to the savepoint, counted (``knots_bronze_dropped_total{reason="write_failed"}``) and
  logged by type, and the batch commits exactly as it would without Bronze. With Bronze
  on or off the stored signals, counters, cursors, origins and work items are the same,
  row for row. ``VIBESOAR_BRONZE_ENABLED=false`` switches it off (an emergency setting).
  Each Bronze item names the connector definition version and the named request that
  read it (``connector_version``, ``request_name``; CN-021); both stay empty for a code
  connector.
- **Bronze on notebooks** (ADR 0021 section 3, ND3, ND5, NB-021): a source read through a
  Bronze intake notebook (``vibesoar_worker.connectors.notebooks``) was sealed into Bronze by
  the broker before the notebook saw it. The intake processes **the sealed set of the
  tick**, never what the notebook made of it: every delivered item, and the transport
  rejects as rejects (a ``too_deep`` or ``oversize`` item with its id and time, so it is
  counted and passed by the cursor as before; a ``transport_schema`` item counted once, on
  its first seal). A tick whose notebook proposed a cursor beyond what it sealed is refused
  (``cursor_ahead``): a failed read, nothing stored, the cursor stays. The batch
  transaction then writes each processed item's outcome into ``bronze_outcomes`` (insert
  only, keyed by its seal; ``flow`` with the deciding version, or ``builtin``) instead of a
  Bronze row of its own, in a savepoint as the Bronze write; an item already decided (a
  re-read of the same seal) is left alone, a held batch writes none, transport rejects
  take none. Everything the batch stores besides is the same as without notebooks.
- **Read shadow** (ADR 0018 K7, CN-021): after every successful PROD read the intake hands
  the items to ``vibesoar_worker.connectors.shadow.after_read``. While a version that
  changes this source's reads is in TEST, at most every 4th poll the candidate reads the
  same window in the background and the items are compared by id there; the hook never
  waits, never raises and never changes the PROD poll.

``SealedTick`` is imported for typing only, and ``connectors.notebooks`` inside the
methods that use it: the notebook runtime imports the kernel host, which imports flows.
"""

import asyncio
import json
import re
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Protocol, runtime_checkable

import structlog
from prometheus_client import Counter, Gauge, Histogram
from pydantic import Field, JsonValue, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import CircuitBreaker, Connector, ConnectorEvent
from vibesoar_connector_sdk.circuit import BreakerState
from vibesoar_contracts.enums import Classification
from vibesoar_contracts.layers import TRANSPORT_REJECTS, BronzeOutcome, BronzeStep
from vibesoar_contracts.signals import Signal, SignalDisposition
from vibesoar_db.models import Signal as SignalRow
from vibesoar_layers.bronze import BronzeItem, BronzeWriter, WriteReport
from vibesoar_layers.ceilings import recorded
from vibesoar_layers.sealing import ItemOutcome
from vibesoar_layers.settings import BronzeSettings, load_settings
from vibesoar_policy.classification import rank
from vibesoar_policy.testing import CanaryRegistration, SignalTrust, classify_signal
from vibesoar_worker.connectors import shadow
from vibesoar_worker.connectors.versions import DefinitionVersion
from vibesoar_worker.detection.service import utcnow
from vibesoar_worker.detection.signals import CorrelationInput, CorrelationResult
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.signals import metrics, normalisers, phishing_triage, store
from vibesoar_worker.signals.normalisers import Outcome, SignalRecord, Status
from vibesoar_worker.signals.store import CounterMode, CursorUpdate

if TYPE_CHECKING:
    from vibesoar_worker.connectors.notebooks import SealedTick

log = structlog.get_logger("vibesoar.signals")

Clock = Callable[[], datetime]
ReceivedAt = Callable[[ConnectorEvent], datetime]
Disposer = Callable[[Signal], SignalDisposition]
MAX_DEPTH = 24
"""Deepest nesting of a payload a normaliser ever sees; deeper items are ``too_deep``."""
MAX_BOUNDARY_IDS = 4000


class IntakeSettings(BaseSettings):
    """``VIBESOAR_SIGNALS_*``."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_SIGNALS_", env_file=".env", extra="ignore", frozen=True
    )

    lookback_minutes: int = Field(default=60, ge=1, le=24 * 60)
    """Where a source that was never read before starts. Never used to skip a gap."""
    max_batch: int = Field(default=2000, ge=1, le=20_000)
    """Items processed per source and poll; the rest waits for the next poll."""
    max_payload_bytes: int = Field(default=64 * 1024, ge=1024, le=1024 * 1024)
    max_clock_skew_seconds: int = Field(default=300, ge=0, le=3600)
    """An item seen further in the future than this is rejected (``future``)."""
    max_age_days: int = Field(default=90, ge=1, le=3650)
    """An item seen longer ago than this is rejected (``too_old``)."""
    read_timeout_seconds: float = Field(default=20.0, gt=0, le=300)
    """One source read; a hanging source never holds up the others longer than this."""
    breaker_failures: int = Field(default=5, ge=1, le=1000)
    breaker_reset_seconds: float = Field(default=30.0, gt=0, le=3600)
    canary_registration_hours: int = Field(default=24, ge=1, le=7 * 24)
    """How long a canary run's registration makes its signals ``testing`` (LR-1)."""


class CircuitOpen(Exception):  # noqa: N818 - named like the SDK's state
    """The source failed too often recently; it is not read until the breaker half-opens."""


class Correlator(Protocol):
    """What the intake needs from detection (``detection.SignalCorrelator``)."""

    async def correlate(self, signal: CorrelationInput) -> CorrelationResult: ...


@dataclass
class SourceReport:
    source_id: str
    fetched: int = 0
    stored: int = 0
    refetched: int = 0
    duplicates: int = 0
    rejected: int = 0
    ignored: int = 0
    correlated: int = 0
    suppressed: int = 0
    false_positive: int = 0
    deferred: bool = False
    error: str | None = None
    rejections: dict[str, int] = field(default_factory=dict)
    signal_ids: list[str] = field(default_factory=list)
    pending: list["Candidate"] = field(default_factory=list)
    """Stored signals waiting for correlation (``poll_once`` correlates after all reads)."""

    def reject(self, reason: str) -> str:
        label = metrics.reason_label(reason)
        self.rejected += 1
        self.rejections[label] = self.rejections.get(label, 0) + 1
        return label


@dataclass(frozen=True)
class Candidate:
    signal: Signal
    record: SignalRecord
    impersonation: bool = False
    """Looks like a canary, but no canary run registered it (LR-1): real, flagged."""


def payload_size(event: ConnectorEvent) -> int:
    return len(json.dumps(event.payload, separators=(",", ":"), ensure_ascii=False).encode())


def depth(value: JsonValue, limit: int = MAX_DEPTH) -> int:
    """Nesting depth of a JSON value, iteratively and at most ``limit + 1``."""
    deepest = 0
    stack: list[tuple[JsonValue, int]] = [(value, 1)]
    while stack:
        item, level = stack.pop()
        deepest = max(deepest, level)
        if deepest > limit:
            return deepest
        if isinstance(item, dict):
            stack.extend((v, level + 1) for v in item.values())
        elif isinstance(item, list):
            stack.extend((v, level + 1) for v in item)
    return deepest


async def _mark_testing(session: AsyncSession, signals: Sequence[Signal]) -> None:
    """Store ``Signal.testing`` for the canary signals just inserted, in the same
    transaction (``store.insert_signals`` writes the KN-013 columns only)."""
    ids = [uuid.UUID(s.id) for s in signals if s.testing]
    if ids:
        await session.execute(update(SignalRow).where(SignalRow.id.in_(ids)).values(testing=True))


_REASON_CODE = re.compile(r"^[a-z][a-z0-9_]{1,39}$")


def _reason_code(reason: str | None, label: str) -> str:
    """The rejection's reason code for Bronze: the normaliser's or flow's own code (codes
    only, ``RunSink`` maps a flow's to its catalog), else the counted label."""
    if reason is not None and _REASON_CODE.match(reason) and reason not in TRANSPORT_REJECTS:
        return reason
    return label


def _kinds(entity_refs: Sequence[str]) -> list[str]:
    """Entity kinds only (``device``, ``user``), never a key."""
    return sorted({ref.partition(":")[0] for ref in entity_refs})


def _event(raw: object) -> ConnectorEvent | None:
    """One fetched item validated on its own (the SDK would fail the whole list)."""
    try:
        if isinstance(raw, ConnectorEvent):
            return ConnectorEvent.model_validate(raw.model_dump(warnings=False))
        return ConnectorEvent.model_validate(raw)
    except (ValidationError, RecursionError, ValueError, TypeError):
        return None


class BatchHeld(Exception):  # noqa: N818 - named like the state it puts the source in
    """The normaliser could not process the batch as a whole: a flow run failed. The
    intake stores nothing of it, keeps the cursor and reads the batch again later.

    ``item_caused``: the flow code ran on the batch and failed (an exception, the kernel
    died), so one item may be the cause; otherwise (sandbox unavailable, ``fd_budget``,
    hash mismatch, a timeout) the environment is, and the batch is only retried."""

    def __init__(self, summary: str, *, item_caused: bool) -> None:
        super().__init__(summary)
        self.summary = summary[:200]
        self.item_caused = item_caused


@runtime_checkable
class HoldingNormaliser(Protocol):
    """A normaliser that raises :class:`BatchHeld` instead of rejecting a whole batch
    (``flows.FlowNormaliser``). ``normalise`` keeps rejecting for every other caller."""

    def normalise_or_hold(self, batch: Sequence[ConnectorEvent]) -> list[Outcome]: ...


class HoldSettings(BaseSettings):
    """``VIBESOAR_SIGNALS_HOLD_*``: retries of a held batch."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_SIGNALS_HOLD_", env_file=".env", extra="ignore", frozen=True
    )

    retry_seconds: float = Field(default=5.0, gt=0, le=600)
    """First retry; environment failures back off exponentially from here."""
    max_backoff_seconds: float = Field(default=300.0, gt=0, le=3600)
    isolate_after: int = Field(default=3, ge=1, le=100)
    """Content failures in a row before the batch is halved, and at one item before that
    item is quarantined."""


HELD_SECONDS = Gauge(
    "vibesoar_signals_source_held_seconds",
    "Seconds a source's batch has been held by failing flow runs (0: flowing). Alert > 300.",
    ["source"],
)
HELD_RETRIES = Counter(
    "vibesoar_signals_batch_retries_total",
    "Polls whose batch was held because the source's flow run failed (cursor unchanged).",
    ["source"],
)
QUARANTINED = Counter(
    "vibesoar_signals_quarantined_total",
    "Single items rejected because the promoted flow fails on them alone, again and again.",
    ["source"],
)


BRONZE_ROWS = Counter(
    "knots_bronze_rows_total",
    "Bronze rows stored by the signal intake, per source and Silver outcome.",
    ["source", "outcome"],
)
BRONZE_BYTES = Counter(
    "knots_bronze_bytes_total",
    "Canonical payload bytes stored in Bronze (dropped payloads count nothing).",
    ["source"],
)
BRONZE_DROPPED = Counter(
    "knots_bronze_dropped_total",
    "Committed items whose Bronze row or payload was not stored: budget (metadata and hash "
    "kept), a skip reason of the writer, or write_failed (the savepoint was rolled back).",
    ["source", "reason"],
)
BRONZE_WRITE_SECONDS = Histogram(
    "knots_bronze_write_seconds",
    "Time the Bronze write adds to a batch's transaction (savepoint included).",
    buckets=(0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5),
)
BRONZE_ENABLED = Gauge(
    "knots_bronze_enabled",
    "1 while the signal intake writes Bronze; 0 when VIBESOAR_BRONZE_ENABLED=false.",
)
WRITE_FAILED = "write_failed"
"""``knots_bronze_dropped_total`` reason of a batch whose Bronze write was rolled back."""
INVALID_ITEM = "invalid_item"
"""... of an item that is not a valid Bronze item (never expected: counted, not raised)."""
OUTCOME_FAILED = "outcome_failed"
"""... of a sealed batch whose ``bronze_outcomes`` write was rolled back (NB-021)."""
BRONZE_OUTCOMES = Counter(
    "knots_bronze_outcomes_total",
    "Outcomes the signal intake wrote for items the broker sealed (Bronze on notebooks).",
    ["source", "outcome"],
)
SEALED_REJECTS = frozenset({"too_deep", "oversize"})
"""The transport rejects of a sealed events read that keep their id and time (ND3)."""


def _sealed_items(tick: "SealedTick", delivered: Sequence[object]) -> list[object]:
    """The sealed set of a tick as the intake reads it: the delivered events, a stand-in
    for each ``too_deep`` or ``oversize`` reject (its id and time; its reason comes from
    the seal), and one invalid item for each ``transport_schema`` reject sealed for the
    first time (counted ``transport_schema`` as before)."""
    items = list(delivered)
    for reject in tick.rejects:
        if reject.reason.value in SEALED_REJECTS and reject.transport_id is not None:
            if reject.occurred_at is None or reject.transport_id in tick.refs:
                continue
            items.append(
                ConnectorEvent(
                    id=reject.transport_id,
                    kind=reject.event_kind or "unmapped",
                    occurred_at=reject.occurred_at,
                )
            )
        elif reject.state.value != "duplicate" and reject.reason.value == "transport_schema":
            items.append({})
    return items


def _forced_rejects(tick: "SealedTick | None") -> dict[str, str]:
    """Transport id -> the seal's reason, for the stand-ins of :func:`_sealed_items`."""
    if tick is None:
        return {}
    return {
        r.transport_id: r.reason.value
        for r in tick.rejects
        if r.transport_id is not None
        and r.reason.value in SEALED_REJECTS
        and r.transport_id not in tick.refs
    }


class ProdChanged(Exception):  # noqa: N818 - named like the run's failure code
    """A reprocessed batch was not decided by the approved PROD version (ADR 0019 3.7):
    the built-in normaliser or another version decided it, so PROD changed after the run
    was approved. Nothing of the batch is stored; the run fails with ``prod_changed``."""


@dataclass(frozen=True)
class DecidedBatch:
    """A normaliser's outcomes and who decided them: the PROD flow version (and its
    recorded run), or ``flow_id is None`` for the built-in normaliser."""

    outcomes: list[Outcome]
    flow_id: str | None = None
    flow_version: int | None = None
    run_id: uuid.UUID | None = None


@runtime_checkable
class DecidingNormaliser(Protocol):
    """A normaliser that says which flow version decided a batch
    (``flows.FlowNormaliser.decide``)."""

    def decide(
        self, batch: Sequence[ConnectorEvent], *, hold: bool, record_origins: bool = True
    ) -> DecidedBatch: ...


@dataclass(frozen=True)
class Verdict:
    """What Bronze records of one committed item (ids and codes only)."""

    outcome: BronzeOutcome
    reason: str | None = None
    by_flow: bool = False
    """The source's flow decided it (not the intake's own checks or a built-in)."""


@dataclass
class SourceHold:
    """A source whose batch is held: since when, how often, the next try, the batch
    size while the item that breaks the flow is searched for."""

    since: datetime
    retry_at: datetime
    summary: str
    failures: int = 0
    content_failures: int = 0
    limit: int | None = None
    successes: int = 0

    def failed(
        self, error: BatchHeld, now: datetime, size: int, settings: HoldSettings
    ) -> "SourceHold":
        """Count a held batch and set the next retry. After ``isolate_after`` content
        failures a batch is halved, so the half without the culprit goes through; one item
        failing on its own is quarantined on the next poll."""
        self.failures += 1
        self.successes = 0
        self.summary = error.summary
        if error.item_caused:
            self.content_failures += 1
            if self.content_failures >= settings.isolate_after:
                if size > 1:
                    self.limit, self.content_failures = max(1, size // 2), 0
                else:
                    self.limit = 1
            delay = settings.retry_seconds
        else:
            delay = min(
                settings.max_backoff_seconds,
                settings.retry_seconds * 2 ** min(self.failures - 1, 20),
            )
        self.retry_at = now + timedelta(seconds=delay)
        return self

    def isolated(self, settings: HoldSettings) -> bool:
        """At one item, failing on its content often enough: quarantine it."""
        return self.limit == 1 and self.content_failures >= settings.isolate_after

    def succeeded(self, settings: HoldSettings) -> bool:
        """A batch went through. ``True``: the hold is over."""
        if self.limit is None:
            return True
        self.successes += 1
        self.failures = self.content_failures = 0
        return self.successes >= settings.isolate_after


class SignalIntake:
    """Reads every source, ingests its batches and correlates the new signals.

    - ``floors``: the lowest classification per source (``SourceSpec.min_classification``).
    - ``holds``: the sources whose batch a failed flow run holds (LR-7), in memory: after a
      restart the batch is simply read again from the saved cursor.
    - ``bronze``: writes Bronze in the batch's transaction; ``None`` while Bronze is off.
    - ``_sealed``: the sealed tick of each source's last read through a notebook (NB-021).
    - ``_read_with``: the definition version and request of each source's last read
      (Bronze).
    """

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        connectors: Mapping[str, Connector],
        *,
        correlator: Correlator | None = None,
        settings: IntakeSettings | None = None,
        floors: Mapping[str, Classification] | None = None,
        now: Clock = utcnow,
        bronze: BronzeSettings | None = None,
    ) -> None:
        self.sessions = sessions
        self.connectors = dict(connectors)
        self.sources = list(self.connectors)
        self.correlator = correlator
        self.settings = settings if settings is not None else IntakeSettings()
        self.floors = dict(floors or {})
        self._now = now
        self._breakers = {
            source: CircuitBreaker(
                failure_threshold=self.settings.breaker_failures,
                reset_timeout_seconds=self.settings.breaker_reset_seconds,
            )
            for source in self.sources
        }
        self._last_success: dict[str, datetime] = {}
        self._last_failure: dict[str, datetime] = {}
        self._sealed: dict[str, SealedTick | None] = {}
        self._read_with: dict[str, tuple[DefinitionVersion | None, str | None]] = {}
        self.holds: dict[str, SourceHold] = {}
        self.hold_settings = HoldSettings()
        bronze_settings = bronze if bronze is not None else load_settings()
        self.bronze: BronzeWriter | None = (
            BronzeWriter(bronze_settings) if bronze_settings.enabled else None
        )
        BRONZE_ENABLED.set(1 if self.bronze is not None else 0)

    @property
    def bronze_enabled(self) -> bool:
        return self.bronze is not None

    def read_problem(self, source_id: str, since: datetime) -> str | None:
        """Why reads of ``source_id`` were not healthy since ``since`` (LR-4), or ``None``:
        ``breaker_open`` while its circuit breaker is not closed, ``source_outage`` when a
        read failed since then. ``None`` too for a source this intake does not read."""
        breaker = self._breakers.get(source_id)
        if breaker is None:
            return None
        if breaker.state is not BreakerState.CLOSED:
            return "breaker_open"
        failed = self._last_failure.get(source_id)
        if failed is not None and failed >= since:
            return "source_outage"
        return None

    async def poll_once(self) -> list[SourceReport]:
        """Read and store every source concurrently (a failing or hanging one never holds up
        the rest beyond its own timeout), then correlate the new signals of all sources in
        the order they were observed."""
        reports = list(await asyncio.gather(*(self._isolated(s) for s in self.sources)))
        waiting = sorted(
            ((c, r) for r in reports for c in r.pending),
            key=lambda pair: (pair[0].signal.observed_at, pair[0].signal.id),
        )
        for candidate, report in waiting:
            await self._correlate(report.source_id, candidate, report, record_metrics=True)
        for report in reports:
            report.pending.clear()
        return reports

    async def run(self, stop: asyncio.Event, interval: float = 5.0) -> None:
        while not stop.is_set():
            await self.poll_once()
            try:
                await asyncio.wait_for(stop.wait(), timeout=interval)
            except TimeoutError:
                continue

    async def _isolated(self, source_id: str) -> SourceReport:
        """Poll one source; its failure is that source's only (counted, logged by type)."""
        try:
            return await self.poll_source(source_id)
        except Exception as error:
            metrics.SOURCE_ERRORS.labels(source_id).inc()
            log.error("signal source failed", source=source_id, error=type(error).__name__)
            return SourceReport(source_id, error=type(error).__name__)

    async def _cursor(self, source_id: str, now: datetime) -> CursorUpdate:
        async with self.sessions() as session, session.begin():
            await store.scope(session)
            saved = await store.load_cursor(session, source_id)
        if saved is not None:
            return saved
        return CursorUpdate(now - timedelta(minutes=self.settings.lookback_minutes), frozenset())

    async def _fetch(self, source_id: str, since: datetime) -> list[object]:
        """Read the source behind its breaker and timeout. A notebook that proposed a
        cursor beyond what its tick sealed fails the read (``cursor_ahead``, ND5). The read
        shadow hook never waits and never raises."""
        breaker = self._breakers[source_id]
        if not breaker.allow():
            msg = "circuit open"
            raise CircuitOpen(msg)
        from vibesoar_worker.connectors.notebooks import CursorAheadError, recording_seal

        started = self._now()
        self._sealed.pop(source_id, None)
        try:
            with shadow.recording_read() as read, recording_seal() as sealed:
                async with asyncio.timeout(self.settings.read_timeout_seconds):
                    raw: object = await self.connectors[source_id].fetch_events(since)
            if sealed.tick is not None and sealed.tick.cursor_ahead():
                raise CursorAheadError(f"{source_id}: cursor_ahead")
        except Exception as error:
            breaker.record_failure(type(error).__name__)
            raise
        breaker.record_success()
        if not isinstance(raw, list):
            msg = "fetch_events did not return a list"
            raise TypeError(msg)
        self._read_with[source_id] = (read.version, read.request_name)
        items = list(raw)
        shadow.after_read(source_id, since, started, items)
        if sealed.tick is not None:
            self._sealed[source_id] = sealed.tick
            return _sealed_items(sealed.tick, items)
        return items

    async def poll_source(self, source_id: str) -> SourceReport:
        """Read one source from its cursor and ingest the batch.

        Any read failure (unreachable, timeout, circuit open, broken connector) is a failed
        read of this source. Items read again behind the cursor were processed before: a
        sealed tick records them as ``passed`` (NB-023 counts a seal of them without an
        outcome as unaccounted). While a hold looks for the item that breaks the flow, the
        batch is exactly ``limit`` items and the cursor's boundary ids keep the rest of an
        instant for the next poll; otherwise the batch ends after ``max_batch`` items, and
        the items of one instant are never split across polls."""
        now = self._now()
        report = SourceReport(source_id)
        hold = self.holds.get(source_id)
        if hold is not None and now < hold.retry_at:
            report.error = f"BatchHeld: {hold.summary}"
            HELD_SECONDS.labels(source_id).set((now - hold.since).total_seconds())
            return report
        cursor = await self._cursor(source_id, now)
        try:
            raw_items = await self._fetch(source_id, cursor.at)
        except Exception as error:
            report.error = type(error).__name__
            self._last_failure[source_id] = now
            metrics.SOURCE_ERRORS.labels(source_id).inc()
            self._poll_lag(source_id, now)
            log.warning("signal source unavailable", source=source_id, error=report.error)
            return report
        self._last_success[source_id] = now
        metrics.LAST_SUCCESS.labels(source_id).set(now.timestamp())
        self._poll_lag(source_id, now)
        events: list[ConnectorEvent] = []
        passed: set[str] = set()
        invalid = 0
        for raw in raw_items:
            event = _event(raw)
            if event is None:
                invalid += 1
            elif event.occurred_at > cursor.at or (
                event.occurred_at == cursor.at and event.id not in cursor.boundary_ids
            ):
                events.append(event)
            else:
                passed.add(event.id)
        sealed_tick = self._sealed.get(source_id)
        if sealed_tick is not None:
            sealed_tick.passed = frozenset(passed - {e.id for e in events})
        events.sort(key=lambda e: (e.occurred_at, e.id))
        batch = events
        if hold is not None and hold.limit is not None and len(events) > hold.limit:
            batch, report.deferred = events[: hold.limit], True
        elif len(events) > self.settings.max_batch:
            batch = events[: self.settings.max_batch]
            boundary = batch[-1].occurred_at
            batch = [e for e in events if e.occurred_at <= boundary]
            report.deferred = True
        update = cursor
        if batch:
            at = batch[-1].occurred_at
            ids = {e.id for e in batch if e.occurred_at == at}
            if at == cursor.at:
                ids |= cursor.boundary_ids
            update = CursorUpdate(at, frozenset(sorted(ids)[-MAX_BOUNDARY_IDS:]))
        quarantine = hold is not None and hold.isolated(self.hold_settings)
        sealed = self._sealed.pop(source_id, None)
        try:
            await self.ingest(
                source_id,
                batch,
                report=report,
                received_at=lambda _e: now,
                invalid=invalid,
                invalid_at=now,
                cursor=update,
                defer_correlation=True,
                hold_failed_runs=not quarantine,
                sealed=sealed,
            )
        except BatchHeld as held:
            self._held(source_id, held, now, len(batch), report)
            return report
        self._released(source_id, report, quarantined=quarantine)
        return report

    def _held(
        self, source_id: str, held: BatchHeld, now: datetime, size: int, report: SourceReport
    ) -> None:
        """Nothing of the batch was stored and the cursor was not saved: try again later."""
        hold = self.holds.get(source_id) or SourceHold(since=now, retry_at=now, summary="")
        self.holds[source_id] = hold.failed(held, now, size, self.hold_settings)
        report.error = f"BatchHeld: {held.summary}"
        HELD_RETRIES.labels(source_id).inc()
        HELD_SECONDS.labels(source_id).set((now - hold.since).total_seconds())
        log.error(
            "signal batch held",
            source=source_id,
            error=held.summary,
            items=size,
            failures=hold.failures,
            held_seconds=(now - hold.since).total_seconds(),
        )

    def _released(self, source_id: str, report: SourceReport, *, quarantined: bool) -> None:
        hold = self.holds.get(source_id)
        if hold is None:
            return
        if quarantined:
            QUARANTINED.labels(source_id).inc(report.rejections.get("normaliser_error", 0))
            log.error("signal item quarantined", source=source_id, error=hold.summary)
            del self.holds[source_id]
        elif hold.succeeded(self.hold_settings):
            del self.holds[source_id]
        if source_id not in self.holds:
            HELD_SECONDS.labels(source_id).set(0)

    def _poll_lag(self, source_id: str, now: datetime) -> None:
        last = self._last_success.get(source_id)
        if last is not None:
            metrics.POLL_LAG.labels(source_id).set(max(0.0, (now - last).total_seconds()))

    async def _normalise(
        self,
        source_id: str,
        events: Sequence[ConnectorEvent],
        *,
        hold: bool = False,
        record_origins: bool = True,
        forced: Mapping[str, str] | None = None,
    ) -> DecidedBatch:
        """Run the source's normaliser on the items that pass the prechecks, in a thread:
        a flow normaliser (KN-014) runs a sandboxed kernel and must not block the worker's
        event loop; the built-in ones are pure functions. A broken normaliser or flow fails
        closed, counted as ``normaliser_error``."""
        normaliser = normalisers.normaliser_for(source_id)
        if normaliser is None:
            return DecidedBatch(
                [Outcome(e.id, Status.REJECTED, reason="no_normaliser") for e in events]
            )
        accepted: list[ConnectorEvent] = []
        outcomes: dict[str, Outcome] = {}
        for event in events:
            precheck = (forced or {}).get(event.id) or self._precheck(event)
            if precheck is not None:
                outcomes[event.id] = Outcome(event.id, Status.REJECTED, reason=precheck)
            else:
                accepted.append(event)
        decided = DecidedBatch([])
        try:
            if accepted and isinstance(normaliser, DecidingNormaliser):
                decided = await asyncio.to_thread(
                    normaliser.decide, accepted, hold=hold, record_origins=record_origins
                )
                produced = decided.outcomes
            elif hold and accepted and isinstance(normaliser, HoldingNormaliser):
                produced = await asyncio.to_thread(normaliser.normalise_or_hold, accepted)
            else:
                produced = await asyncio.to_thread(normaliser.normalise, accepted)
        except BatchHeld:
            raise
        except Exception as error:
            log.error("normaliser failed", source=source_id, error=type(error).__name__)
            produced = []
        by_id = {o.event_id: o for o in produced if isinstance(o, Outcome)}
        for event in accepted:
            outcomes[event.id] = by_id.get(
                event.id, Outcome(event.id, Status.REJECTED, reason="normaliser_error")
            )
        return DecidedBatch(
            [outcomes[e.id] for e in events],
            flow_id=decided.flow_id,
            flow_version=decided.flow_version,
            run_id=decided.run_id,
        )

    def _check_reprocessed(
        self,
        source_id: str,
        events: Sequence[ConnectorEvent],
        decided: DecidedBatch,
        approved: tuple[str, int] | None,
    ) -> None:
        """:class:`ProdChanged` unless the approved flow version decided the batch, with a
        recorded run (every new signal gets its ``reprocessed`` origin, ADR 0019 3.7). A
        batch the intake's own checks rejected entirely reached no normaliser: nothing of
        it is stored, so nothing is refused."""
        if not any(self._precheck(e) is None for e in events):
            return
        by = (decided.flow_id, decided.flow_version)
        if decided.flow_id is None or decided.flow_version is None:
            reason = "builtin"
        elif approved is not None and by != approved:
            reason = "other_version"
        elif decided.run_id is None and any(o.status is Status.EMITTED for o in decided.outcomes):
            reason = "no_run"
        else:
            return
        log.warning(
            "reprocessed batch refused",
            source=source_id,
            reason=reason,
            flow=decided.flow_id,
            version=decided.flow_version,
        )
        raise ProdChanged(reason)

    def _precheck(self, event: ConnectorEvent) -> str | None:
        """The intake's own reject reason before any normaliser runs, or ``None``."""
        if depth(event.payload) > MAX_DEPTH:
            return "too_deep"
        if payload_size(event) > self.settings.max_payload_bytes:
            return "oversize"
        return None

    async def _registrations(
        self, source_id: str, outcomes: Sequence[Outcome], *, emitted: bool = True
    ) -> dict[str, CanaryRegistration]:
        """The canary registrations of the batch's signals (LR-1), one lookup per batch.
        ``emitted=False``: of the items that are no signal instead (Bronze's ``testing``)."""
        ids = [
            str(signal_id(source_id, o.event_id))
            for o in outcomes
            if (o.status is Status.EMITTED) is emitted
        ]
        if not ids:
            return {}
        since = self._now() - timedelta(hours=self.settings.canary_registration_hours)
        async with self.sessions() as session, session.begin():
            await store.scope(session)
            return await store.canary_registrations(session, ids, since)

    def _candidate(
        self,
        source_id: str,
        outcome: Outcome,
        received: datetime,
        disposer: Disposer | None,
        registrations: Mapping[str, CanaryRegistration] | None = None,
    ) -> Candidate | str:
        """The validated signal, or the rejection reason."""
        try:
            record = SignalRecord.model_validate(outcome.record)
        except ValidationError:
            return "record_schema"
        skew = timedelta(seconds=self.settings.max_clock_skew_seconds)
        if record.observed_at > received + skew:
            return "future"
        if record.observed_at < received - timedelta(days=self.settings.max_age_days):
            return "too_old"
        classification = record.classification
        floor = self.floors.get(source_id, Classification.INTERNAL)
        if rank(floor) > rank(classification):
            classification = floor
        sid = str(signal_id(source_id, outcome.event_id))
        trust = classify_signal(sid, record.entity_refs, (registrations or {}).get(sid))
        try:
            signal = Signal(
                id=sid,
                source_id=source_id,
                external_id=record.external_id,
                kind=record.kind,
                severity=record.severity,
                title=record.title,
                observed_at=record.observed_at,
                received_at=received,
                entity_refs=list(record.entity_refs),
                disposition=SignalDisposition.NEW,
                classification=classification,
                testing=trust is SignalTrust.TESTING,
            )
            if disposer is not None:
                decided = disposer(signal)
                if decided is not SignalDisposition.NEW:
                    signal = Signal.model_validate(
                        {**signal.model_dump(by_alias=False), "disposition": decided}
                    )
        except ValidationError:
            return "contract"
        return Candidate(signal, record, trust is SignalTrust.CANARY_IMPERSONATION)

    async def _bronze_registrations(
        self, session: AsyncSession, source_id: str, outcomes: Sequence[Outcome]
    ) -> dict[str, CanaryRegistration]:
        """The canary registrations of the items that became no signal (their Bronze
        ``testing``), in the batch's transaction; nothing to look up in most batches."""
        ids = [
            str(signal_id(source_id, o.event_id))
            for o in outcomes
            if o.status is not Status.EMITTED
            and not (o.status is Status.REJECTED and o.reason in TRANSPORT_REJECTS)
        ]
        if not ids:
            return {}
        since = self._now() - timedelta(hours=self.settings.canary_registration_hours)
        return await store.canary_registrations(session, ids, since)

    def _bronze_items(
        self,
        source_id: str,
        events: Sequence[ConnectorEvent],
        verdicts: Mapping[str, Verdict],
        received: Mapping[str, datetime],
        decided: DecidedBatch,
        *,
        duplicates: frozenset[str],
        testing: frozenset[str],
        registrations: Mapping[str, CanaryRegistration],
    ) -> list[BronzeItem]:
        """The batch's committed items as Bronze items (LAYERS L5): every item that passed
        the transport boundary, the transport rejects left out. Each names the definition
        version and request of the read (CN-021); a code connector has none (ADR 0018). An
        item that does not validate is never expected: it is counted and logged by ids
        only, never raised."""
        items: list[BronzeItem] = []
        invalid = 0
        version, request_name = self._read_with.get(source_id, (None, None))
        for event in events:
            verdict = verdicts.get(event.id)
            if verdict is None:
                continue
            uid = signal_id(source_id, event.id)
            sid = str(uid)
            outcome = verdict.outcome
            if outcome is BronzeOutcome.EMITTED and sid in duplicates:
                outcome = BronzeOutcome.DUPLICATE
            by_flow = verdict.by_flow and decided.flow_id is not None
            if outcome is BronzeOutcome.EMITTED or outcome is BronzeOutcome.DUPLICATE:
                is_testing = sid in testing
            else:
                trust = classify_signal(sid, event.entity_ids, registrations.get(sid))
                is_testing = trust is SignalTrust.TESTING
            try:
                items.append(
                    BronzeItem(
                        id=uid,
                        source_id=source_id,
                        event_kind=event.kind,
                        occurred_at=event.occurred_at,
                        received_at=received[event.id],
                        outcome=outcome,
                        step=BronzeStep.FLOW if by_flow else BronzeStep.BUILTIN,
                        transport_id=event.id,
                        payload=event.payload,
                        entity_ids=tuple(event.entity_ids),
                        reason=verdict.reason if outcome is BronzeOutcome.REJECTED else None,
                        flow_id=decided.flow_id if by_flow else None,
                        flow_version=decided.flow_version if by_flow else None,
                        connector_version=version.version if version is not None else None,
                        request_name=request_name,
                        testing=is_testing,
                    )
                )
            except ValueError:
                invalid += 1
        if invalid:
            BRONZE_DROPPED.labels(source_id, INVALID_ITEM).inc(invalid)
            log.error("bronze item invalid", source=source_id, count=invalid)
        return items

    async def _write_bronze(
        self,
        session: AsyncSession,
        writer: BronzeWriter,
        source_id: str,
        outcomes: Sequence[Outcome],
        build: Callable[[Mapping[str, CanaryRegistration]], list[BronzeItem]],
    ) -> None:
        """The whole Bronze step in one savepoint of the batch's transaction: the canary
        registrations of the items that are no signal, the items, one
        ``BronzeWriter.write``. Whatever fails in it is rolled back to the savepoint,
        counted and logged by type: Bronze never fails or changes a batch (LY-011). The
        batch's pending changes are flushed outside the savepoint, so an error of theirs
        fails the batch exactly as it would without Bronze."""
        await session.flush()
        started = time.perf_counter()
        try:
            async with session.begin_nested():
                items = build(await self._bronze_registrations(session, source_id, outcomes))
                written = await writer.write(session, items) if items else WriteReport()
        except Exception as error:
            BRONZE_DROPPED.labels(source_id, WRITE_FAILED).inc(len(outcomes))
            log.error(
                "bronze write failed",
                source=source_id,
                error=type(error).__name__,
                items=len(outcomes),
            )
            return
        finally:
            BRONZE_WRITE_SECONDS.observe(time.perf_counter() - started)
        for outcome, count in written.outcomes.items():
            BRONZE_ROWS.labels(source_id, outcome).inc(count)
        if written.bytes:
            BRONZE_BYTES.labels(source_id).inc(written.bytes)
        if written.dropped_budget:
            BRONZE_DROPPED.labels(source_id, "budget").inc(written.dropped_budget)
        for reason, count in written.skipped.items():
            BRONZE_DROPPED.labels(source_id, reason).inc(count)

    async def _write_outcomes(
        self,
        session: AsyncSession,
        source_id: str,
        sealed: "SealedTick",
        events: Sequence[ConnectorEvent],
        verdicts: Mapping[str, Verdict],
        decided: DecidedBatch,
        duplicates: Sequence[str],
    ) -> None:
        """The outcome of every processed item of a sealed tick, keyed by its seal, in a
        savepoint of the batch's transaction: whatever fails in it is rolled back to the
        savepoint, counted and logged by type, and the batch commits as it would without
        it. An item whose seal already has an outcome is left alone (insert only). An item
        passed behind the cursor with a new seal (another UTC day) was processed before:
        it is a ``duplicate``. Transport rejects and unsealed items take none."""
        doubles = frozenset(duplicates)
        outcomes: dict[tuple[datetime, uuid.UUID], ItemOutcome] = {}
        for transport_id in sorted(sealed.passed):
            ref = sealed.ref(transport_id)
            if ref is not None:
                outcomes[ref.received_at, ref.item_id] = ItemOutcome(
                    received_at=ref.received_at,
                    item_id=ref.item_id,
                    outcome=BronzeOutcome.DUPLICATE,
                    step=BronzeStep.BUILTIN,
                )
        for event in events:
            verdict = verdicts.get(event.id)
            ref = sealed.ref(event.id)
            if verdict is None or ref is None:
                continue
            outcome = verdict.outcome
            if outcome is BronzeOutcome.EMITTED and str(signal_id(source_id, event.id)) in doubles:
                outcome = BronzeOutcome.DUPLICATE
            reason = verdict.reason if outcome is BronzeOutcome.REJECTED else None
            if outcome is BronzeOutcome.REJECTED and (
                reason is None or reason in TRANSPORT_REJECTS
            ):
                continue
            by_flow = (
                verdict.by_flow and decided.flow_id is not None and decided.flow_version is not None
            )
            key = (ref.received_at, ref.item_id)
            try:
                outcomes[key] = ItemOutcome(
                    received_at=ref.received_at,
                    item_id=ref.item_id,
                    outcome=outcome,
                    step=BronzeStep.FLOW if by_flow else BronzeStep.BUILTIN,
                    reason=reason,
                    flow_id=decided.flow_id if by_flow else None,
                    flow_version=decided.flow_version if by_flow else None,
                )
            except ValueError:
                BRONZE_DROPPED.labels(source_id, INVALID_ITEM).inc()
        if not outcomes:
            return
        from vibesoar_worker.connectors.notebooks import record_new_outcomes

        await session.flush()
        started = time.perf_counter()
        try:
            async with session.begin_nested():
                fresh = await record_new_outcomes(session, list(outcomes.values()))
        except Exception as error:
            BRONZE_DROPPED.labels(source_id, OUTCOME_FAILED).inc(len(outcomes))
            log.error(
                "bronze outcomes failed",
                source=source_id,
                error=type(error).__name__,
                items=len(outcomes),
            )
            return
        finally:
            BRONZE_WRITE_SECONDS.observe(time.perf_counter() - started)
        for item in fresh:
            BRONZE_OUTCOMES.labels(source_id, item.outcome.value).inc()

    async def ingest(
        self,
        source_id: str,
        events: Sequence[ConnectorEvent],
        *,
        received_at: ReceivedAt,
        report: SourceReport | None = None,
        link_ticket_id: str | None = None,
        disposer: Disposer | None = None,
        counter_mode: CounterMode = CounterMode.ADD,
        correlate: bool = True,
        record_metrics: bool = True,
        invalid: int = 0,
        invalid_at: datetime | None = None,
        cursor: CursorUpdate | None = None,
        defer_correlation: bool = False,
        hold_failed_runs: bool = False,
        record_bronze: bool = True,
        reprocessed: bool = False,
        approved_flow: tuple[str, int] | None = None,
        sealed: "SealedTick | None" = None,
    ) -> SourceReport:
        """Normalise, validate and store ``events`` of ``source_id``, then correlate the new
        signals. ``link_ticket_id`` links them to that work item instead (portal reports);
        ``disposer`` decides a disposition up front (the backfill's history). ``invalid``
        items failed the transport validation (``transport_schema``) and are only counted.
        ``cursor`` is saved in the same transaction as the signals. ``hold_failed_runs``:
        a failed flow run raises :class:`BatchHeld` before anything is stored (the poll),
        instead of rejecting the batch.

        ``record_bronze=False`` leaves this batch out of Bronze (the backfill's history
        before the retention). ``reprocessed`` (LAYERS L9, LY-020): the items come from
        Bronze; their new signals' origins are marked ``reprocessed``, nothing is written
        to Bronze again and no cursor moves (passing one is refused). A reprocessed batch
        must be decided by a flow (with a recorded run), and by ``approved_flow`` (flow id,
        version) when given: if the built-in normaliser or another version decided it,
        :class:`ProdChanged` is raised before anything is stored.

        ``sealed``: the tick of a Bronze intake notebook the items came from (NB-021): its
        transport rejects keep the seal's reason, and the batch writes each item's outcome
        into ``bronze_outcomes`` instead of a Bronze row.

        ``correlate``: live reports are correlated and their phishing reports triaged,
        never the simulator's history (SM-014). A signal the intake's own checks reject
        after the normaliser emitted it was not rejected by the flow. A flagged signal that
        is not correlated now is flagged right away; the others once their correlation
        decided where they belong (``_correlate``)."""
        if reprocessed and cursor is not None:
            msg = "a reprocessed batch never moves a cursor"
            raise ValueError(msg)
        if approved_flow is not None and not reprocessed:
            msg = "only a reprocessed batch names its approved flow version"
            raise ValueError(msg)
        report = report if report is not None else SourceReport(source_id)
        unique = list({e.id: e for e in events}.values())
        report.fetched += len(events)
        report.refetched += len(events) - len(unique)
        if record_metrics and len(events) > len(unique):
            metrics.REFETCHED.labels(source_id).inc(len(events) - len(unique))
        decided = await self._normalise(
            source_id,
            unique,
            hold=hold_failed_runs,
            record_origins=not reprocessed,
            forced=_forced_rejects(sealed),
        )
        outcomes = decided.outcomes
        if reprocessed:
            self._check_reprocessed(source_id, unique, decided, approved_flow)
        registrations = await self._registrations(source_id, outcomes)
        bronze = self.bronze if record_bronze and not reprocessed and recorded(source_id) else None
        verdicts: dict[str, Verdict] = {}
        received = {e.id: received_at(e) for e in unique}
        candidates: list[Candidate] = []
        rejected_at: list[datetime] = []
        rejected_reasons: dict[str, int] = {}
        if invalid:
            report.fetched += invalid
            for _ in range(invalid):
                label = report.reject("transport_schema")
                rejected_reasons[label] = rejected_reasons.get(label, 0) + 1
                rejected_at.append(invalid_at if invalid_at is not None else self._now())
            if record_metrics:
                log.info(
                    "signal rejected", source=source_id, reason="transport_schema", count=invalid
                )
        for event, outcome in zip(unique, outcomes, strict=True):
            if outcome.status is Status.IGNORED:
                report.ignored += 1
                verdicts[event.id] = Verdict(BronzeOutcome.IGNORED, by_flow=True)
                continue
            reason: str | None = outcome.reason or "schema"
            by_flow = True
            if outcome.status is Status.EMITTED:
                built = self._candidate(
                    source_id, outcome, received[event.id], disposer, registrations
                )
                if isinstance(built, Candidate):
                    candidates.append(built)
                    verdicts[event.id] = Verdict(BronzeOutcome.EMITTED, by_flow=True)
                    continue
                reason, by_flow = built, False
            label = report.reject(reason or "schema")
            if outcome.reason not in TRANSPORT_REJECTS or outcome.status is Status.EMITTED:
                verdicts[event.id] = Verdict(
                    BronzeOutcome.REJECTED, _reason_code(reason, label), by_flow
                )
            rejected_reasons[label] = rejected_reasons.get(label, 0) + 1
            rejected_at.append(received[event.id])
            if record_metrics:
                log.info(
                    "signal rejected", source=source_id, reason=label, fields=list(outcome.fields)
                )
        linked = False
        triaged = 0
        async with self.sessions() as session, session.begin():
            await store.scope(session)
            await store.lock_source(session, source_id)
            if link_ticket_id is not None and await store.ticket_exists(session, link_ticket_id):
                linked = True
                candidates = [
                    Candidate(
                        Signal.model_validate(
                            {
                                **c.signal.model_dump(by_alias=False),
                                "ticket_id": link_ticket_id,
                                "disposition": SignalDisposition.CORRELATED,
                            }
                        ),
                        c.record,
                        c.impersonation,
                    )
                    for c in candidates
                ]
            result = await store.insert_signals(session, [c.signal for c in candidates])
            by_id = {c.signal.id: c for c in candidates}
            await _mark_testing(session, [by_id[i].signal for i in result.inserted])
            if correlate:
                events_by_id = {str(signal_id(source_id, e.id)): e for e in unique}
                triaged = await phishing_triage.request_triage(
                    session,
                    [(by_id[i].signal, events_by_id[i]) for i in result.inserted],
                    self._now(),
                )
            flagged = [i for i in result.inserted if by_id[i].impersonation]
            await store.mark_impersonation(session, flagged)
            for i in flagged:
                candidate = by_id[i]
                if not self._will_correlate(candidate, correlate=correlate, linked=linked):
                    store.emit_impersonation(
                        session,
                        candidate.signal,
                        candidate.signal.ticket_id,
                        _kinds(candidate.signal.entity_refs),
                    )
            await store.add_counts(
                session,
                source_id,
                rejected=rejected_at,
                duplicates=[by_id[i].signal.received_at for i in result.duplicates],
                mode=counter_mode,
            )
            if cursor is not None:
                await store.save_cursor(session, source_id, cursor)
            if (
                reprocessed
                and decided.flow_id is not None
                and decided.flow_version is not None
                and decided.run_id is not None
            ):
                await store.record_reprocessed_origins(
                    session,
                    [uuid.UUID(i) for i in result.inserted],
                    decided.flow_id,
                    decided.flow_version,
                    decided.run_id,
                )
            if sealed is not None and not reprocessed:
                await self._write_outcomes(
                    session, source_id, sealed, unique, verdicts, decided, result.duplicates
                )
            elif bronze is not None and verdicts:
                duplicates = frozenset(result.duplicates)
                testing = frozenset(c.signal.id for c in candidates if c.signal.testing)

                def build(registrations: Mapping[str, CanaryRegistration]) -> list[BronzeItem]:
                    return self._bronze_items(
                        source_id,
                        unique,
                        verdicts,
                        received,
                        decided,
                        duplicates=duplicates,
                        testing=testing,
                        registrations=registrations,
                    )

                await self._write_bronze(session, bronze, source_id, outcomes, build)
        if triaged:
            await phishing_triage.defer()
        stored = [by_id[i] for i in result.inserted]
        impersonations = sum(1 for c in stored if c.impersonation)
        if impersonations and record_metrics:
            metrics.CANARY_IMPERSONATION.labels(source_id).inc(impersonations)
            log.warning(
                "signal looks like a canary without a registration",
                source=source_id,
                count=impersonations,
                reason="canary_impersonation",
            )
        report.stored += len(stored)
        report.refetched += len(result.refetched)
        report.duplicates += len(result.duplicates)
        report.signal_ids.extend(c.signal.id for c in stored)
        for candidate in stored:
            disposition = candidate.signal.disposition
            if disposition is SignalDisposition.SUPPRESSED:
                report.suppressed += 1
            elif disposition is SignalDisposition.FALSE_POSITIVE:
                report.false_positive += 1
            elif disposition is SignalDisposition.CORRELATED:
                report.correlated += 1
        if record_metrics and result.refetched:
            metrics.REFETCHED.labels(source_id).inc(len(result.refetched))
        if record_metrics:
            ignored = sum(1 for o in outcomes if o.status is Status.IGNORED)
            self._count(
                source_id,
                stored,
                duplicates=len(result.duplicates),
                ignored=ignored,
                rejected=rejected_reasons,
                linked=linked,
            )
        if correlate and not linked and self.correlator is not None:
            for candidate in stored:
                if candidate.signal.disposition is not SignalDisposition.NEW:
                    continue
                if defer_correlation:
                    report.pending.append(candidate)
                else:
                    await self._correlate(source_id, candidate, report, record_metrics)
        return report

    def _will_correlate(self, candidate: Candidate, *, correlate: bool, linked: bool) -> bool:
        return (
            correlate
            and not linked
            and self.correlator is not None
            and candidate.signal.disposition is SignalDisposition.NEW
        )

    async def _flag_impersonation(self, candidate: Candidate, ticket_id: str | None) -> None:
        async with self.sessions() as session, session.begin():
            await store.scope(session)
            store.emit_impersonation(
                session, candidate.signal, ticket_id, _kinds(candidate.signal.entity_refs)
            )

    async def _correlate(
        self, source_id: str, candidate: Candidate, report: SourceReport, record_metrics: bool
    ) -> None:
        """Correlate one stored signal. A correlator failure leaves the signal stored and
        new; the error is counted."""
        if self.correlator is None:
            return
        signal, record = candidate.signal, candidate.record
        try:
            result = await self.correlator.correlate(
                CorrelationInput(
                    id=signal.id,
                    source_id=signal.source_id,
                    external_id=signal.external_id,
                    kind=signal.kind,
                    severity=signal.severity,
                    title=signal.title,
                    observed_at=signal.observed_at,
                    entity_refs=tuple(signal.entity_refs),
                    classification=signal.classification,
                    category=record.category,
                    techniques=tuple(record.techniques),
                    testing=signal.testing,
                )
            )
        except Exception as error:
            metrics.CORRELATION_ERRORS.labels(source_id).inc()
            log.error("signal not correlated", source=source_id, error=type(error).__name__)
            if candidate.impersonation:
                await self._flag_impersonation(candidate, None)
            return
        if candidate.impersonation:
            await self._flag_impersonation(candidate, result.ticket_id)
        counter = None
        if result.disposition is SignalDisposition.CORRELATED:
            report.correlated += 1
            counter = metrics.CORRELATED
        elif result.disposition is SignalDisposition.SUPPRESSED:
            report.suppressed += 1
            counter = metrics.SUPPRESSED
        elif result.disposition is SignalDisposition.FALSE_POSITIVE:
            report.false_positive += 1
            counter = metrics.FALSE_POSITIVE
        if record_metrics and counter is not None and not signal.testing:
            counter.labels(source_id).inc()

    def _count(
        self,
        source_id: str,
        stored: Sequence[Candidate],
        *,
        duplicates: int,
        ignored: int,
        rejected: Mapping[str, int],
        linked: bool,
    ) -> None:
        """Count a stored batch; canary signals are counted in no business figure (LIVE
        L9)."""
        stored = [c for c in stored if not c.signal.testing]
        metrics.RECEIVED.labels(source_id).inc(len(stored))
        if duplicates:
            metrics.DUPLICATES.labels(source_id).inc(duplicates)
        if ignored:
            metrics.IGNORED.labels(source_id).inc(ignored)
        for reason, count in rejected.items():
            metrics.REJECTED.labels(source_id, reason).inc(count)
        if linked:
            metrics.CORRELATED.labels(source_id).inc(len(stored))
        metrics.observe_lags(
            source_id,
            ((c.signal.received_at - c.signal.observed_at).total_seconds() for c in stored),
        )
