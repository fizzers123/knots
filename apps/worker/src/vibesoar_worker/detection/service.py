"""Detection intake: poll the provider, normalise, deduplicate, correlate, route, write.

**The Bronze tap** (ADR 0019 section 3, LAYERS L17, LY-023). The poll reads its events
directly (``fetch_events``), not through the signal intake, so it records them in Bronze
itself, through :class:`vibesoar_layers.bronze.BronzeWriter`, with the step
``builtin:detection`` and the source's ceiling as classification:

- an event that became an **alert** is recorded in the alert's own ingest transaction,
  under the id of the alert's signal (``signal_id(<connector>, "alert:<external id>")``,
  the key ``provider:externalId``), so the lineage of the work item finds it by the alert
  key: ``emitted`` when the alert opened or joined an incident, ``duplicate`` when a work
  item already held it. KNOTS Simple Detection records the event of each of its alerts;
- every other fetched item is recorded in one transaction per poll, under
  ``signal_id(<connector>, "event:<event id>")``: ``ignored`` for another kind (and for a
  rules' event whose decision is finished without an alert), ``rejected`` with ``schema``
  for an alert payload that fails validation, and ``rejected`` with ``decision_failed``
  for a rules' event whose decision failed. An event whose decision is pending is
  recorded by the poll that finds it decided.

Transport rejects (the runner's per-item validation) are never recorded (LAYERS L5).

**Bronze on notebooks** (ADR 0021 section 3, ND3, NB-021): an event read through a Bronze
intake notebook was sealed into Bronze by the broker before anyone saw it. The tap then
writes **no second Bronze row**: the same outcomes go into ``bronze_outcomes`` under the
event's seal (step ``builtin:detection``), in the same transactions and savepoints. A
re-poll's duplicate receipt names the same seal, which keeps its first outcome (insert
only); a pending decision writes none until a poll finds it decided.
Every write runs in a savepoint: whatever fails in it is rolled back to the savepoint,
counted (``knots_bronze_tap_dropped_total{reason="write_failed"}``) and logged by type,
and the poll goes on exactly as without the tap. Nothing the poll decides, stores or
emits depends on it (the equivalence test). Items recorded by this process are kept in
memory while they are inside the lookback, so a re-poll costs no database work; the
writer de-duplicates by id per UTC day. ``VIBESOAR_BRONZE_ENABLED=false`` switches it off.

**Canary items are never ingested** (NB-037, security review LR-1). The canary of a Silver
record notebook or a Gold notebook publishes registered events into a source this poll
reads (``defender-endpoint``, ``entra-id``). An event that names a canary-format entity is
looked up in ``canary_runs``: registered by a run within 24 hours and naming only that
run's declared entities, it is left out on ``legacy`` and on ``gold`` (counted in
``vibesoar_detection_canary_items_total``; a sealed one gets the tap's outcome ``ignored``).
Everything else stays real: a look-alike without a registration opens its incident as
today. Without a look-alike the poll reads nothing more.

**The Gold read** (ADR 0021 sections 1 and 5, ND11, ND12, NB-040). With Detection's
capability switch on ``gold`` (the latest ``capability_switches`` row; none is ``legacy``,
today's behaviour), correlation reads the Gold record of an alert instead of parsing the
product's payload. The poll still reads its provider exactly as before: that read is the
intake tick that seals the items into Bronze and feeds the Silver notebooks, and the tap
records its outcomes as before. What changes is where an alert comes from:

- an ``alert`` event of a source whose Silver carries endpoint alerts
  (``silver.endpoint_alerts``, :data:`GOLD_ALERT_SOURCES`) is the Gold record
  ``gold.detection.alerts`` of its key (the provider and the product's alert id, the key
  ``provider:externalId`` correlation deduplicates by); an event whose Silver run rejected
  it (``silver_outcomes``) is ``rejected`` as a payload the parser refuses;
- KNOTS Simple Detection gives its rules the Gold record ``gold.detection.detection_events``
  of an event of a source whose Silver carries events (:data:`GOLD_EVENT_SOURCES`: its
  home record sources and Identity's ``entra-id``, the contract's Silver input), through
  ``simple.gold_event``; the events of any other source are read as before;
- an item whose Gold record is not there yet is waited for, at most
  ``VIBESOAR_DETECTION_GOLD_WAIT_SECONDS`` (4) from when this process first fetched it, so
  the poll that first reads an alert opens its incident (the Silver run and the Gold tick
  take about a second). Still missing, it is left for the next poll: nothing is written
  for it, the tap included;
- **never blind** (NFR-12): an item still without a Gold record after
  ``VIBESOAR_DETECTION_GOLD_FALLBACK_SECONDS`` (60), an item that was not sealed (a source
  not read through a Bronze notebook: there is no Silver of it) or a Gold record that is
  not a valid alert is parsed as with ``legacy``, counted in
  ``vibesoar_detection_gold_items_total{outcome="fallback_*"}`` and logged by id.

Nothing else differs: deduplication, correlation, routing, the incident, its events, the
entities and the tap are the same code. ``test_gold_equivalence.py`` proves both modes
write the same rows on the simulator story and on the seeded world. The equivalence shadow
of a switch (NB-034) compares the same two reads through the consumer
``detection-alerts`` (:func:`register_equivalence`).

**The poll follows the source's rate budget** (NB-094). A source whose events read draws
from a declared budget (``capability.yaml`` ``rateLimits``, Defender for Endpoint's 100 a
minute and 1,500 an hour, :mod:`vibesoar_worker.connectors.budgets`) is read only while
the poll stays inside ``VIBESOAR_DETECTION_POLL_BUDGET_SHARE`` (0.75) of every window,
spread evenly (3.2 s for 1,500 an hour); the rest is for the other callers (a read shadow
adds a quarter of the poll's reads, then schedules, canaries, enrichment, UEBA). A
skipped read is counted in ``vibesoar_detection_poll_skipped_total{source,reason}``:
``budget`` is not an outage and degrades nothing; ``blocked`` (the product's
``Retry-After`` still runs) degrades the source as an outage does. Nothing is lost: every
poll reads its lookback window (120 minutes), so the next allowed read catches up. A
source without a declared budget is read on every poll (every 2 s, the in-process mocks).
"""

import asyncio
import re
import sys
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import TYPE_CHECKING, Final

import structlog
from prometheus_client import Counter, Histogram
from pydantic import Field, JsonValue, ValidationError, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import select, tuple_
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ConnectorError,
    ConnectorEvent,
    ConnectorRegistry,
    UnknownConnectorError,
)
from vibesoar_contracts.capability_data import DETECTION as DETECTION_CONTRACT
from vibesoar_contracts.capability_data import AlertRecord
from vibesoar_contracts.decisions import SIMPLE_NAMES
from vibesoar_contracts.enums import Capability, Classification, EntityKind, Priority, Step
from vibesoar_contracts.ids import entity_kind_of
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_contracts.notebooks import CapabilitySwitchMode, DatasetInput
from vibesoar_contracts.signals import SignalKind, SignalSeverity
from vibesoar_contracts.silver import ENDPOINT_ALERTS, SOURCE_DATASETS, SilverEvent
from vibesoar_contracts.suppressions import SuppressionMatchOutcome, SuppressionOutcome
from vibesoar_db import capability_switches as switches
from vibesoar_db.models import SilverOutcome, StepProvider
from vibesoar_layers.bronze import BronzeItem, BronzeWriter, WriteReport
from vibesoar_layers.datasets import DatasetReader, DatasetRefusedError
from vibesoar_layers.settings import BronzeSettings, load_settings
from vibesoar_policy.config.connectors.active import active_connectors
from vibesoar_policy.suppressions import MatchSignal
from vibesoar_policy.testing import SignalTrust, canary_lookalike, classify_signal
from vibesoar_worker.connectors.budgets import RateBudgets
from vibesoar_worker.detection import store
from vibesoar_worker.detection.models import (
    BUILTIN,
    Alert,
    AlertSeverity,
    IngestAction,
    IngestOutcome,
    PollReport,
)
from vibesoar_worker.detection.normalize import (
    ALERT_KIND,
    NORMALIZERS,
    AlertRejectedError,
    known_entities,
    normalize,
)
from vibesoar_worker.detection.routing import RoutingTable, default_routing
from vibesoar_worker.detection.simple import (
    MAX_ENTITY_REFS as MAX_EVENT_ENTITIES,
)
from vibesoar_worker.detection.simple import (
    Assessment,
    SimpleDetection,
    context_of,
    default_sources,
    gold_event,
)
from vibesoar_worker.detection.suppressions import (
    Matched,
    OperationalSuppressions,
    match_signal,
    record_match,
)
from vibesoar_worker.detection.text import plain_text

if TYPE_CHECKING:
    from vibesoar_worker.capability_data.equivalence import EquivalenceContext, Outputs
    from vibesoar_worker.connectors.notebooks import SealedRef

log = structlog.get_logger("vibesoar.detection")

Clock = Callable[[], datetime]
BUILTIN_LABEL = SIMPLE_NAMES[Capability.DETECTION]
"""The step provider ``builtin`` is shown as KNOTS Simple Detection (SIMPLE S1)."""


DECISIONS_MODULE = "vibesoar_worker.flows.decisions"
"""Never imported from here: the flows package installs flow normalisers when it is
imported, and the notebook runtime (imported only for typing) imports the kernel host,
which imports flows."""
_RULE_SOURCE = re.compile(r"^[a-z][a-z0-9_-]{1,63}/[a-z][a-z0-9_]{1,99}$")


def utcnow() -> datetime:
    return datetime.now(UTC)


class DetectionSettings(BaseSettings):
    """``VIBESOAR_DETECTION_*``. Defaults are the demo's."""

    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_DETECTION_", env_file=".env", extra="ignore", frozen=True
    )

    default_provider: str = Field(
        default="defender-endpoint",
        pattern=r"^(builtin|[a-z][a-z0-9_-]{1,63})$",
        description="Used when step_providers has no row for (detection, detect).",
    )
    window_minutes: int = Field(default=30, ge=1, le=24 * 60)
    lookback_minutes: int = Field(default=120, ge=1, le=7 * 24 * 60)
    poll_seconds: float = Field(default=2.0, gt=0, le=60)
    poll_budget_share: float = Field(
        default=0.75,
        gt=0,
        le=1,
        description="The share of a source's declared rate budget the poll may use (NB-094); "
        "the rest is headroom for the other callers of the same request: a read shadow "
        "adds a quarter of the poll's reads while a candidate is in TEST (0.75 x 1.25), "
        "schedules, canaries, enrichment and UEBA a few per hour.",
    )
    correlation_kinds: frozenset[EntityKind] = frozenset({EntityKind.DEVICE, EntityKind.USER})
    rule_sources: frozenset[str] = Field(
        default=frozenset(),
        description="KNOTS Simple Detection: ``<connector>/<event kind>`` sent to the "
        "decision ``detection_rules``; empty means the log sources of the packaged rules.",
    )
    decision_requests_per_poll: int = Field(
        default=200,
        ge=1,
        le=5000,
        description="New detection decisions one poll requests at most (oldest events first); "
        "the rest wait for the next poll.",
    )
    gold_wait_seconds: float = Field(
        default=4.0,
        ge=0,
        le=30,
        description="With the switch on gold: how long a poll waits for the Gold record of "
        "an item this process fetched for the first time (the Silver run and the Gold tick).",
    )
    gold_fallback_seconds: float = Field(
        default=60.0,
        ge=1,
        le=3600,
        description="With the switch on gold: an item still without its Gold record after "
        "this long is parsed as with legacy (counted), so detection never goes blind.",
    )

    @field_validator("rule_sources")
    @classmethod
    def _sources(cls, value: frozenset[str]) -> frozenset[str]:
        for source in value:
            if not _RULE_SOURCE.match(source):
                msg = "a rule source is <connector>/<event kind>"
                raise ValueError(msg)
        return value

    @property
    def window(self) -> timedelta:
        return timedelta(minutes=self.window_minutes)

    @property
    def lookback(self) -> timedelta:
        return timedelta(minutes=self.lookback_minutes)


TAP_ROWS = Counter(
    "knots_bronze_tap_rows_total",
    "Bronze rows stored by the detection poll's tap, per source and outcome.",
    ["source", "outcome"],
)
TAP_BYTES = Counter(
    "knots_bronze_tap_bytes_total",
    "Canonical payload bytes the detection tap stored in Bronze (dropped payloads count nothing).",
    ["source"],
)
TAP_DROPPED = Counter(
    "knots_bronze_tap_dropped_total",
    "Fetched items of the detection poll whose Bronze row or payload was not stored: "
    "budget (metadata and hash kept), a skip reason of the writer, invalid_item, or "
    "write_failed (rolled back; tried again by the next poll).",
    ["source", "reason"],
)
TAP_WRITE_SECONDS = Histogram(
    "knots_bronze_tap_write_seconds",
    "Time one Bronze write of the detection tap takes (savepoint included).",
    buckets=(0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5),
)
TAP_OUTCOMES = Counter(
    "knots_bronze_tap_outcomes_total",
    "Outcomes the detection tap wrote for items the broker sealed (Bronze on notebooks).",
    ["source", "outcome"],
)
WRITE_FAILED = "write_failed"
INVALID_ITEM = "invalid_item"
REJECTED_SCHEMA = "schema"
"""The reason of an alert payload that fails its product model (``AlertRejectedError``)."""
REJECTED_DECISION = "decision_failed"
"""The reason of a rules' event whose ``detection_rules`` decision failed."""


def _failed(source: str, count: int, error: Exception) -> None:
    """A rolled back tap write: counted and logged by type, ids and counts only."""
    TAP_DROPPED.labels(source, WRITE_FAILED).inc(count)
    log.error("bronze tap write failed", connector=source, error=type(error).__name__, items=count)


def alert_item_id(alert: Alert) -> uuid.UUID:
    """The Bronze id of the item an alert was raised on: the id of the alert's signal
    (``store.record_alert_signal``), so the lineage finds it by the alert key."""
    external = alert.external_id if alert.provider != BUILTIN else f"{BUILTIN}:{alert.external_id}"
    return store.signal_id(store.alert_source(alert), f"alert:{external}")


def event_item_id(connector_id: str, event_id: str) -> uuid.UUID:
    """The Bronze id of a fetched item that raised no alert. ``event:`` keeps it apart
    from every alert's id and from the signal intake's ids (``signal_id(source, id)``)."""
    return store.signal_id(connector_id, f"event:{event_id}")


GOLD_ALERT_SOURCES: Final = frozenset(
    s for s in DETECTION_CONTRACT.home_sources if ENDPOINT_ALERTS in SOURCE_DATASETS.get(s, ())
)
"""Detection's home sources whose Silver carries endpoint alerts: their alerts are Gold's."""
GOLD_EVENT_SOURCES: Final = frozenset(
    {s for s in DETECTION_CONTRACT.home_sources if s in SOURCE_DATASETS}
    | {i.source for i in DETECTION_CONTRACT.silver_inputs if i.dataset == "events"}
)
"""The sources whose ``silver.events`` Detection's Gold carries: its home sources with a
Silver record notebook, and the contract's Silver inputs of events (Identity's ``entra-id``,
NB2). Their events reach KNOTS Simple Detection from Gold."""
GOLD_ALERTS: Final = "gold.detection.alerts"
GOLD_EVENTS: Final = "gold.detection.detection_events"
GOLD_INPUTS: Final = (DatasetInput(dataset=GOLD_ALERTS), DatasetInput(dataset=GOLD_EVENTS))
"""What the detection poll reads of Detection's Gold (``DatasetReader``)."""
CANARY_REGISTRATION_HOURS: Final = 24
"""How long a canary run's registration leaves its items out (the intake's default)."""
CANARY_ITEMS = Counter(
    "vibesoar_detection_canary_items_total",
    "Fetched items a canary run registered (NB-037, LR-1): left out, never ingested.",
    ["connector"],
)
POLL_SKIPPED = Counter(
    "vibesoar_detection_poll_skipped_total",
    "Source reads the detection poll did not send for the source's rate budget (NB-094): "
    "budget (the poll's share is used) or blocked (the product's Retry-After).",
    ["source", "reason"],
)
GOLD_POLL_SECONDS: Final = 0.05
"""How often a poll looks again while it waits for Gold."""
EQUIVALENCE_CONSUMER: Final = "detection-alerts"
EQUIVALENCE_MODULE: Final = "vibesoar_worker.capability_data.equivalence"

GOLD_ITEMS = Counter(
    "vibesoar_detection_gold_items_total",
    "Fetched items the detection poll read from Gold (switch gold), per source and outcome: "
    "gold, rejected (its Silver run rejected it), pending (left for the next poll), "
    "fallback_unsealed, fallback_late, fallback_invalid, fallback_entities (read as with "
    "legacy).",
    ["source", "outcome"],
)
GOLD_WAIT_SECONDS = Histogram(
    "vibesoar_detection_gold_wait_seconds",
    "How long one detection poll waited for the Gold records of its new items.",
    buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0),
)


def gold_alert_id(connector_id: str, event: ConnectorEvent) -> str | None:
    """The alert id an ``alert`` event of ``connector_id`` carries, the ``externalId`` of its
    Gold record: the product's own id for a product with a normaliser (``payload.id``, as
    ``DefenderAlertPayload`` reads it), else the event's id (``normalize_generic``). ``None``
    when the payload names none (its Silver run rejects it)."""
    if connector_id not in NORMALIZERS:
        return event.id
    found = event.payload.get("id")
    if not isinstance(found, str):
        return None
    cleaned = found.strip()
    if not cleaned or len(cleaned) > 200 or any(c.isspace() for c in cleaned):
        return None
    return cleaned


def alert_of_gold(record: AlertRecord) -> Alert:
    """The alert correlation reads, from its Gold record (ND12); ``ValidationError`` if the
    record is no valid alert. The record's ``signalId``, ``classification`` and ``testing``
    are not the poll's: it routes and classifies as before, and never ingests a canary."""
    return Alert(
        provider=record.provider,
        external_id=record.external_id,
        via=record.via,
        capability=record.capability,
        title=record.title,
        severity=AlertSeverity(record.severity.value),
        occurred_at=record.occurred_at,
        entity_ids=list(record.entity_ids),
        primary_entity_id=record.primary_entity_id,
        category=record.category,
        techniques=list(record.techniques),
        rule_id=record.rule_id,
        decision_id=record.decision_id,
        decided_by=record.decided_by,
        fallback_reason=record.fallback_reason,
    )


@dataclass(frozen=True)
class GoldItem:
    """A fetched item the poll reads from Gold: its source, the event and its seal."""

    connector_id: str
    event: ConnectorEvent
    sealed: "SealedRef | None"

    @property
    def ident(self) -> tuple[str, str]:
        return self.connector_id, self.event.id

    @property
    def seal(self) -> tuple[datetime, uuid.UUID] | None:
        return None if self.sealed is None else (self.sealed.received_at, self.sealed.item_id)


@dataclass
class GoldFound:
    """What one look at Gold found for a poll's items."""

    alerts: dict[tuple[str, str], AlertRecord] = field(default_factory=dict)
    events: dict[tuple[str, str], SilverEvent] = field(default_factory=dict)
    rejected: set[tuple[datetime, uuid.UUID]] = field(default_factory=set)


class GoldVerdict(StrEnum):
    GOLD = "gold"
    REJECTED = "rejected"
    PENDING = "pending"
    FALLBACK_UNSEALED = "fallback_unsealed"
    FALLBACK_LATE = "fallback_late"
    FALLBACK_INVALID = "fallback_invalid"
    FALLBACK_ENTITIES = "fallback_entities"
    """A rules' event with more known entities than Silver keeps (``silver.events`` holds
    the first 50, as the rules' context does): the poll's own check of a detection's
    entities (``simple.alert_of``) and an oversized event's default read all of them."""

    @property
    def fallback(self) -> bool:
        return self.value.startswith("fallback_")


def alert_json(alert: Alert) -> dict[str, JsonValue]:
    """An alert as the equivalence shadow compares it (camelCase JSON)."""
    dumped: dict[str, JsonValue] = alert.model_dump(mode="json", by_alias=True)
    return dumped


@dataclass(frozen=True)
class TapItem:
    """One fetched item for Bronze: where it came from, its id and its outcome."""

    id: uuid.UUID
    connector_id: str
    event: ConnectorEvent
    outcome: BronzeOutcome
    reason: str | None = None
    sealed: "SealedRef | None" = None
    """The broker's seal of the event (read through a Bronze notebook): its outcome goes
    there, and no Bronze row of the tap's own."""

    def bronze(self, received_at: datetime) -> BronzeItem:
        """The writer's item. Raises ``ValueError`` (never naming a value) if invalid.

        It is never ``testing``: code connectors have no definition version (ADR 0018), and
        no canary runs through this poll (it ingests with ``testing=False``)."""
        return BronzeItem(
            id=self.id,
            source_id=self.connector_id,
            event_kind=self.event.kind,
            occurred_at=self.event.occurred_at,
            received_at=received_at,
            outcome=self.outcome,
            step=BronzeStep.BUILTIN_DETECTION,
            transport_id=self.event.id,
            payload=self.event.payload,
            entity_ids=tuple(self.event.entity_ids),
            reason=self.reason,
            testing=False,
        )


@dataclass
class AlertTap:
    """The event an alert was raised on; :meth:`DetectionService.ingest` records it in
    the alert's transaction and sets ``written`` once the savepoint holds."""

    connector_id: str
    event: ConnectorEvent
    written: bool = False
    sealed: "SealedRef | None" = None
    """The broker's seal of the event (Bronze on notebooks)."""


def _register_decision_default() -> None:
    """Once the decision registry exists, make sure it holds detection's default: a replaced
    registry would not import this module again. Never imports the registry itself (see
    :data:`DECISIONS_MODULE`)."""
    if DECISIONS_MODULE in sys.modules:
        from vibesoar_worker.detection import decision_spec

        decision_spec.register_spec()


@dataclass(frozen=True)
class Collected:
    """One poll's read: what :meth:`DetectionService.collect` returns, plus the tap's
    items (the event of each alert by alert key, and every other fetched item)."""

    alerts: list[Alert]
    rejected: int
    degraded: list[str]
    taps: dict[str, AlertTap] = field(default_factory=dict)
    others: list[TapItem] = field(default_factory=list)


class DetectionService:
    """The detection poll of one process.

    - ``suppressions``: the SOC's suppressions (FT-030), after the duplicate check, before
      routing.
    - ``_budgets``: the rate budgets the poll follows (NB-094), the process's in the worker
      (``runtime.build_default_service``); ``None``: no gate, every poll reads.
    - ``known_alerts``: alert key -> ticket that holds it without a detection outbox event
      (the demo seed's SEC-INC-48213). Such an alert is a duplicate while that ticket exists.
    - ``simple``: KNOTS Simple Detection, the provider ``builtin`` (decision
      ``detection_rules``).
    - ``bronze``: the Bronze tap's writer; ``None`` while Bronze is off.
    - ``_recorded``: items this process recorded (id -> event time), kept while inside the
      lookback.
    - ``_decided``: seals this process wrote an outcome for (key -> event time), inside the
      lookback.
    - ``_gold_seen``: items waiting for Gold (source, event id) -> (first fetched,
      monotonic; event time), kept while they are inside the lookback and unresolved.
    """

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        registry: ConnectorRegistry,
        *,
        settings: DetectionSettings | None = None,
        routing: RoutingTable | None = None,
        simple: SimpleDetection | None = None,
        now: Clock = utcnow,
        known_alerts: Mapping[str, str] | None = None,
        bronze: BronzeSettings | None = None,
        budgets: RateBudgets | None = None,
        suppressions: OperationalSuppressions | None = None,
    ) -> None:
        self.sessions = sessions
        self._budgets = budgets
        self.suppressions = suppressions if suppressions is not None else OperationalSuppressions()
        self.registry = registry
        self.known_alerts: dict[str, str] = dict(known_alerts or {})
        self.settings = settings if settings is not None else DetectionSettings()
        self.routing = routing if routing is not None else default_routing()
        self._now = now
        _register_decision_default()
        self.simple = (
            simple
            if simple is not None
            else SimpleDetection(
                sessions,
                now=self.now,
                sources=self.settings.rule_sources or default_sources(),
                requests_per_poll=self.settings.decision_requests_per_poll,
            )
        )
        bronze_settings = bronze if bronze is not None else load_settings()
        self.bronze: BronzeWriter | None = (
            BronzeWriter(bronze_settings) if bronze_settings.enabled else None
        )
        self._recorded: dict[uuid.UUID, datetime] = {}
        self._decided: dict[tuple[datetime, uuid.UUID], datetime] = {}
        self._gold_seen: dict[tuple[str, str], tuple[float, datetime]] = {}
        self.monotonic: Callable[[], float] = time.monotonic
        self._registered = False

    def now(self) -> datetime:
        return self._now()

    def _register_once(self) -> None:
        """The process's detection service (``runtime.get_service``, the worker) registers
        the equivalence consumer on its first poll, once the Gold runtime's package is
        loaded (never imported from here: it loads the flows). Other services (tests, a
        second service) register nothing. The process's service is read from the runtime
        module's own state: it has no accessor that would not build one."""
        if self._registered or EQUIVALENCE_MODULE not in sys.modules:
            return
        from vibesoar_worker.detection import runtime

        process_service = vars(runtime).get("_service")
        if process_service is self:
            register_equivalence()
            self._registered = True

    async def switch(self) -> CapabilitySwitchMode:
        """Detection's capability switch: the latest ``capability_switches`` row, ``gold``
        only with its own record (NB-080), else ``legacy`` (ND11)."""
        async with self.sessions() as session:
            return await switches.switch_mode(session, Capability.DETECTION)

    async def provider(self) -> str:
        """The loaded ``connectors`` version's (detection, detect) provider (FT-061); before
        the domain's first activation ``step_providers``, else the configured default."""
        version = active_connectors()
        if version is not None:
            return version.provider_for(Capability.DETECTION, Step.DETECT)
        async with self.sessions() as session:
            configured = await session.scalar(
                select(StepProvider.provider).where(
                    StepProvider.capability == Capability.DETECTION,
                    StepProvider.step == Step.DETECT,
                )
            )
        return configured or self.settings.default_provider

    def _label(self, alert: Alert) -> str:
        if alert.provider == BUILTIN:
            return BUILTIN_LABEL
        try:
            return self.registry.runner(alert.via).description.product
        except UnknownConnectorError:
            return alert.via

    async def collect(self, provider: str, since: datetime) -> tuple[list[Alert], int, list[str]]:
        """Alerts of ``provider`` since ``since``: (alerts, rejected, degraded connectors)."""
        collected = await self.read(provider, since)
        return collected.alerts, collected.rejected, collected.degraded

    async def read(self, provider: str, since: datetime, *, gold: bool = False) -> Collected:
        """:meth:`collect`, with the Bronze tap's items. ``gold``: Detection's switch is on
        ``gold`` (the Gold read, NB-040).

        The runner validates per item, so a malformed event is counted and the rest of the
        batch goes on (VS-020). The events KNOTS Simple Detection reads were decided by the
        flow (or the KNOTS default) in the worker's decision task; a later poll ingests what
        it found."""
        sources = self.simple.connectors if provider == BUILTIN else [provider]
        alerts: list[Alert] = []
        decide: list[tuple[str, ConnectorEvent]] = []
        rejected = 0
        degraded: list[str] = []
        taps: dict[str, AlertTap] = {}
        others: list[TapItem] = []
        seals: dict[tuple[str, str], SealedRef] = {}
        gold_alerts: list[GoldItem] = []
        gold_events: list[GoldItem] = []
        from vibesoar_worker.connectors.notebooks import recording_seal

        for connector_id in sources:
            skipped = self._over_budget(connector_id)
            if skipped is not None:
                if skipped == "blocked":
                    degraded.append(connector_id)
                continue
            try:
                source = self.registry.runner(connector_id)
                before = source.rejected_count("fetch_events")
                with recording_seal() as recording:
                    events = await source.fetch_events(since)
            except (ConnectorError, UnknownConnectorError) as error:
                log.warning(
                    "detection source unavailable",
                    connector=connector_id,
                    error=type(error).__name__,
                )
                degraded.append(connector_id)
                continue
            if recording.tick is not None:
                for transport_id, ref in recording.tick.refs.items():
                    seals[connector_id, transport_id] = ref
            malformed = source.rejected_count("fetch_events") - before
            if malformed:
                log.warning("events rejected", connector=connector_id, count=malformed)
                rejected += malformed
            events = await self._without_canaries(connector_id, events, seals, others)
            for event in events:
                if provider == BUILTIN:
                    if not self.simple.reads(connector_id, event.kind):
                        others.append(
                            self._other(connector_id, event, BronzeOutcome.IGNORED, seals=seals)
                        )
                    elif gold and connector_id in GOLD_EVENT_SOURCES:
                        sealed = seals.get((connector_id, event.id))
                        gold_events.append(GoldItem(connector_id, event, sealed))
                    else:
                        decide.append((connector_id, event))
                    continue
                if gold and connector_id in GOLD_ALERT_SOURCES and event.kind == ALERT_KIND:
                    sealed = seals.get((connector_id, event.id))
                    gold_alerts.append(GoldItem(connector_id, event, sealed))
                    continue
                rejected += self._normalised(connector_id, event, seals, alerts, taps, others)
        if gold_alerts or gold_events:
            found, verdicts = await self._gold(gold_alerts, gold_events, since)
            for item in gold_alerts:
                verdict = verdicts[item.ident]
                if verdict.fallback:
                    rejected += self._normalised(
                        item.connector_id, item.event, seals, alerts, taps, others
                    )
                elif verdict is GoldVerdict.REJECTED:
                    rejected += 1
                    others.append(
                        self._other(
                            item.connector_id,
                            item.event,
                            BronzeOutcome.REJECTED,
                            REJECTED_SCHEMA,
                            seals=seals,
                        )
                    )
                elif verdict is GoldVerdict.GOLD:
                    alert = alert_of_gold(found.alerts[self._alert_key(item)])
                    alerts.append(alert)
                    taps.setdefault(
                        alert.key, AlertTap(item.connector_id, item.event, sealed=item.sealed)
                    )
            for item in gold_events:
                verdict = verdicts[item.ident]
                if verdict is GoldVerdict.GOLD:
                    decide.append((item.connector_id, gold_event(found.events[item.ident])))
                elif verdict.fallback or verdict is GoldVerdict.REJECTED:
                    decide.append((item.connector_id, item.event))
        if decide:
            assessment = await self.simple.assess(decide)
            alerts.extend(assessment.alerts)
            self._assessed(assessment, taps, others, seals)
        alerts.sort(key=lambda a: (a.occurred_at, a.key))
        return Collected(alerts, rejected, degraded, taps, others)

    def _over_budget(self, connector_id: str) -> str | None:
        """Why the poll does not read ``connector_id`` now (``budget``, ``blocked``), or
        ``None``: no declared budget, or the poll's share has room (NB-094)."""
        if self._budgets is None:
            return None
        budget = self._budgets.events_budget(connector_id)
        if budget is None or budget.poll_allowed(self.settings.poll_budget_share):
            return None
        reason = "blocked" if budget.blocked_for() > 0 else "budget"
        POLL_SKIPPED.labels(connector_id, reason).inc()
        return reason

    async def _without_canaries(
        self,
        connector_id: str,
        events: Sequence[ConnectorEvent],
        seals: Mapping[tuple[str, str], "SealedRef"],
        others: list[TapItem],
    ) -> list[ConnectorEvent]:
        """``events`` without the items a canary run registered (NB-037, LR-1): a Silver
        record or Gold notebook's canary publishes them into this source, and the poll
        never ingests one, on ``legacy`` and on ``gold``. Only an event that names a
        canary-format entity is looked up; a look-alike without a registration (or the
        run's own event naming an undeclared entity) stays real, as today. A sealed canary
        item gets the tap's outcome ``ignored`` under its seal, so it is never unaccounted.
        When the registrations cannot be read every event stays real (the safe
        direction: a visible false alarm, never a hidden alert)."""
        candidates = {
            str(store.signal_id(connector_id, e.id)): e
            for e in events
            if e.entity_ids and any(canary_lookalike(r) for r in e.entity_ids)
        }
        if not candidates:
            return list(events)
        from vibesoar_worker.signals.store import canary_registrations

        since = self.now() - timedelta(hours=CANARY_REGISTRATION_HOURS)
        try:
            async with self.sessions() as session, session.begin():
                registrations = await canary_registrations(session, sorted(candidates), since)
        except SQLAlchemyError as error:
            log.warning("canary registrations unavailable", error=type(error).__name__)
            return list(events)
        left = {
            e.id
            for sid, e in candidates.items()
            if classify_signal(sid, e.entity_ids, registrations.get(sid)) is SignalTrust.TESTING
        }
        if not left:
            return list(events)
        CANARY_ITEMS.labels(connector_id).inc(len(left))
        kept: list[ConnectorEvent] = []
        for event in events:
            if event.id not in left:
                kept.append(event)
            elif (connector_id, event.id) in seals:
                others.append(self._other(connector_id, event, BronzeOutcome.IGNORED, seals=seals))
        log.info("canary items left out", connector=connector_id, count=len(left))
        return kept

    def _normalised(
        self,
        connector_id: str,
        event: ConnectorEvent,
        seals: Mapping[tuple[str, str], "SealedRef"],
        alerts: list[Alert],
        taps: dict[str, AlertTap],
        others: list[TapItem],
    ) -> int:
        """The provider's event parsed as before the Gold read (``legacy``): an alert, an
        ignored event, or a rejected payload (returns 1, else 0)."""
        try:
            alert = normalize(event, connector_id)
        except AlertRejectedError as error:
            log.warning("alert rejected", connector=connector_id, reason=str(error))
            others.append(
                self._other(
                    connector_id, event, BronzeOutcome.REJECTED, REJECTED_SCHEMA, seals=seals
                )
            )
            return 1
        if alert is not None:
            alerts.append(alert)
            taps.setdefault(
                alert.key, AlertTap(connector_id, event, sealed=seals.get((connector_id, event.id)))
            )
        else:
            others.append(self._other(connector_id, event, BronzeOutcome.IGNORED, seals=seals))
        return 0

    @staticmethod
    def _alert_key(item: GoldItem) -> tuple[str, str]:
        return item.connector_id, gold_alert_id(item.connector_id, item.event) or ""

    async def _gold(
        self, alerts: Sequence[GoldItem], events: Sequence[GoldItem], since: datetime
    ) -> tuple[GoldFound, dict[tuple[str, str], GoldVerdict]]:
        """The Gold records of the poll's items and a verdict for each: waits while an
        item fetched for the first time within ``gold_wait_seconds`` has none yet."""
        for ident in [i for i, (_, at) in self._gold_seen.items() if at < since]:
            del self._gold_seen[ident]
        started = self.monotonic()
        for item in (*alerts, *events):
            if item.sealed is not None:
                self._gold_seen.setdefault(item.ident, (started, item.event.occurred_at))
        wait = self.settings.gold_wait_seconds
        waited = False
        while True:
            found = await self._gold_lookup(alerts, events)
            verdicts = self._verdicts(alerts, events, found)
            now = self.monotonic()
            young = [
                ident
                for ident, verdict in verdicts.items()
                if verdict is GoldVerdict.PENDING and now - self._gold_seen[ident][0] < wait
            ]
            if not young:
                break
            waited = True
            await asyncio.sleep(GOLD_POLL_SECONDS)
        if waited:
            GOLD_WAIT_SECONDS.observe(self.monotonic() - started)
        for item in (*alerts, *events):
            verdict = verdicts[item.ident]
            GOLD_ITEMS.labels(item.connector_id, verdict.value).inc()
            if verdict is not GoldVerdict.PENDING:
                self._gold_seen.pop(item.ident, None)
            if verdict.fallback:
                log.warning(
                    "detection gold fallback",
                    connector=item.connector_id,
                    event_id=item.event.id,
                    reason=verdict.value,
                )
        return found, verdicts

    def _verdicts(
        self, alerts: Sequence[GoldItem], events: Sequence[GoldItem], found: GoldFound
    ) -> dict[tuple[str, str], GoldVerdict]:
        now = self.monotonic()
        late = self.settings.gold_fallback_seconds
        verdicts: dict[tuple[str, str], GoldVerdict] = {}

        def pending(item: GoldItem) -> GoldVerdict:
            if item.seal is not None and item.seal in found.rejected:
                return GoldVerdict.REJECTED
            first = self._gold_seen.get(item.ident)
            if first is not None and now - first[0] >= late:
                return GoldVerdict.FALLBACK_LATE
            return GoldVerdict.PENDING

        for item in alerts:
            if item.sealed is None:
                verdicts[item.ident] = GoldVerdict.FALLBACK_UNSEALED
                continue
            record = found.alerts.get(self._alert_key(item))
            if record is None:
                verdicts[item.ident] = pending(item)
                continue
            try:
                alert_of_gold(record)
            except ValidationError:
                verdicts[item.ident] = GoldVerdict.FALLBACK_INVALID
                continue
            verdicts[item.ident] = GoldVerdict.GOLD
        for item in events:
            if item.sealed is None:
                verdicts[item.ident] = GoldVerdict.FALLBACK_UNSEALED
            elif len(known_entities(item.event.entity_ids)) > MAX_EVENT_ENTITIES:
                verdicts[item.ident] = GoldVerdict.FALLBACK_ENTITIES
            elif item.ident in found.events:
                verdicts[item.ident] = GoldVerdict.GOLD
            else:
                verdicts[item.ident] = pending(item)
        return verdicts

    async def _gold_lookup(
        self, alerts: Sequence[GoldItem], events: Sequence[GoldItem]
    ) -> GoldFound:
        """One look at Detection's Gold (by key, one statement per dataset) and at the
        Silver rejections of the items' seals, in system scope. A refused read or a
        database error finds nothing (the items stay pending: the next look, or the next
        poll, tries again)."""
        reader = DatasetReader(Capability.DETECTION, GOLD_INPUTS)
        found = GoldFound()
        alert_keys = sorted({self._alert_key(i) for i in alerts if i.sealed is not None})
        event_keys = sorted({i.ident for i in events if i.sealed is not None})
        seals = sorted({s for i in (*alerts, *events) if (s := i.seal) is not None})
        try:
            async with self.sessions() as session, session.begin():
                await store.scope_system(session)
                if alert_keys:
                    stored = await reader.get_gold(
                        session,
                        GOLD_ALERTS,
                        [{"provider": p, "externalId": e} for p, e in alert_keys],
                    )
                    for key, one in zip(alert_keys, stored, strict=True):
                        if one is not None and isinstance(one.record, AlertRecord):
                            found.alerts[key] = one.record
                if event_keys:
                    stored = await reader.get_gold(
                        session,
                        GOLD_EVENTS,
                        [{"sourceId": c, "eventId": e} for c, e in event_keys],
                    )
                    for key, one in zip(event_keys, stored, strict=True):
                        if one is not None and isinstance(one.record, SilverEvent):
                            found.events[key] = one.record
                if seals:
                    rows = await session.execute(
                        select(SilverOutcome.received_at, SilverOutcome.item_id)
                        .where(tuple_(SilverOutcome.received_at, SilverOutcome.item_id).in_(seals))
                        .distinct()
                    )
                    found.rejected = {(at, item) for at, item in rows}
        except (DatasetRefusedError, SQLAlchemyError) as error:
            log.warning("detection gold unreadable", error=type(error).__name__)
            return GoldFound()
        return found

    async def legacy_outputs(self, now: datetime) -> dict[str, dict[str, JsonValue]]:
        """The equivalence shadow's ``legacy`` side (NB-034): what the poll reads today
        from the sources Gold covers, over the lookback: every alert the parser makes
        (``alert:<key>``) and every event of a rules' source (``event:<source>:<id>``, as
        KNOTS Simple Detection's context). A canary run's registered items are left out as
        the poll leaves them out (NB-037, LR-1): neither side ever ingests one. A source
        that cannot be read raises."""
        since = now - self.settings.lookback
        outputs: dict[str, dict[str, JsonValue]] = {}
        rule_sources = {c for c in self.simple.connectors if c in GOLD_EVENT_SOURCES}
        for connector_id in sorted(GOLD_ALERT_SOURCES | rule_sources):
            fetched = await self.registry.runner(connector_id).fetch_events(since)
            for event in await self._without_canaries(connector_id, fetched, {}, []):
                if connector_id in rule_sources and self.simple.reads(connector_id, event.kind):
                    key = f"event:{connector_id}:{event.id}"
                    outputs.setdefault(key, context_of(connector_id, event))
                if connector_id not in GOLD_ALERT_SOURCES:
                    continue
                try:
                    alert = normalize(event, connector_id)
                except AlertRejectedError:
                    continue
                if alert is not None:
                    outputs.setdefault(f"alert:{alert.key}", alert_json(alert))
        return outputs

    def gold_outputs(
        self, alerts: Sequence[AlertRecord], events: Sequence[SilverEvent], now: datetime
    ) -> dict[str, dict[str, JsonValue]]:
        """The equivalence shadow's ``gold`` side: the same outputs from Detection's Gold
        records (stored, or a candidate's), over the same lookback."""
        since = now - self.settings.lookback
        outputs: dict[str, dict[str, JsonValue]] = {}
        for record in alerts:
            if record.via not in GOLD_ALERT_SOURCES or record.occurred_at < since:
                continue
            try:
                alert = alert_of_gold(record)
            except ValidationError:
                continue
            outputs[f"alert:{alert.key}"] = alert_json(alert)
        for one in events:
            if (
                one.source_id in GOLD_EVENT_SOURCES
                and self.simple.reads(one.source_id, one.kind)
                and one.occurred_at >= since
            ):
                key = f"event:{one.source_id}:{one.event_id}"
                outputs[key] = context_of(one.source_id, gold_event(one))
        return outputs

    @staticmethod
    def _other(
        connector_id: str,
        event: ConnectorEvent,
        outcome: BronzeOutcome,
        reason: str | None = None,
        *,
        seals: Mapping[tuple[str, str], "SealedRef"] | None = None,
    ) -> TapItem:
        return TapItem(
            event_item_id(connector_id, event.id),
            connector_id,
            event,
            outcome,
            reason,
            sealed=(seals or {}).get((connector_id, event.id)),
        )

    def _assessed(
        self,
        assessment: Assessment,
        taps: dict[str, AlertTap],
        others: list[TapItem],
        seals: Mapping[tuple[str, str], "SealedRef"] | None = None,
    ) -> None:
        """KNOTS Simple Detection's events for the tap: each alert's event, the events
        decided without an alert (``ignored``) and those whose decision failed."""
        found = seals or {}
        for key, (connector_id, event) in assessment.sources.items():
            taps.setdefault(
                key, AlertTap(connector_id, event, sealed=found.get((connector_id, event.id)))
            )
        for connector_id, event in assessment.quiet:
            others.append(self._other(connector_id, event, BronzeOutcome.IGNORED, seals=found))
        for connector_id, event in assessment.failed:
            others.append(
                self._other(
                    connector_id, event, BronzeOutcome.REJECTED, REJECTED_DECISION, seals=found
                )
            )

    async def poll_once(self) -> PollReport:
        self._register_once()
        provider = await self.provider()
        gold = await self.switch() is CapabilitySwitchMode.GOLD
        since = self._now() - self.settings.lookback
        collected = await self.read(provider, since, gold=gold)
        alerts, rejected, degraded = collected.alerts, collected.rejected, collected.degraded
        outcomes = await self.ingest_all(alerts, taps=collected.taps)
        await self.tap(collected.others, since)
        report = PollReport(
            provider=provider, outcomes=outcomes, rejected=rejected, degraded=degraded
        )
        if report.count(IngestAction.CREATED) or report.count(IngestAction.ATTACHED):
            log.info(
                "detection poll",
                provider=provider,
                created=report.count(IngestAction.CREATED),
                attached=report.count(IngestAction.ATTACHED),
                rejected=rejected,
            )
        return report

    async def run(self, stop: asyncio.Event, interval: float | None = None) -> None:
        """Poll until ``stop`` is set (the simulator; the worker uses the periodic task)."""
        seconds = interval if interval is not None else self.settings.poll_seconds
        while not stop.is_set():
            await self.poll_once()
            try:
                await asyncio.wait_for(stop.wait(), timeout=seconds)
            except TimeoutError:
                continue

    async def ingest_all(
        self, alerts: Sequence[Alert], *, taps: Mapping[str, AlertTap] | None = None
    ) -> list[IngestOutcome]:
        """Ingest each alert; ``taps``: the event of each alert by key, for Bronze. A tap
        item written is committed with its alert, so the process remembers it."""
        outcomes: list[IngestOutcome] = []
        for alert in alerts:
            raw = None if taps is None else taps.get(alert.key)
            try:
                outcomes.append(await self.ingest(alert, tap=raw))
            except SQLAlchemyError as error:
                log.error("alert not ingested", alert=alert.key, error=type(error).__name__)
                continue
            if raw is not None and raw.written:
                if raw.sealed is not None:
                    key = (raw.sealed.received_at, raw.sealed.item_id)
                    self._decided[key] = raw.event.occurred_at
                else:
                    self._recorded[alert_item_id(alert)] = raw.event.occurred_at
        return outcomes

    async def tap(self, items: Sequence[TapItem], since: datetime) -> None:
        """Record the poll's fetched items that raised no alert, in one transaction of
        their own (one savepoint per source); forget the items that fell out of the
        lookback. Never raises."""
        for item_id in [i for i, at in self._recorded.items() if at < since]:
            del self._recorded[item_id]
        for key in [k for k, at in self._decided.items() if at < since]:
            del self._decided[key]
        await self._tap_sealed([i for i in items if i.sealed is not None])
        if self.bronze is None:
            return
        by_source: dict[str, dict[uuid.UUID, TapItem]] = {}
        for item in items:
            if item.sealed is None and item.id not in self._recorded:
                by_source.setdefault(item.connector_id, {}).setdefault(item.id, item)
        if not by_source:
            return
        held: list[TapItem] = []
        try:
            async with self.sessions() as session, session.begin():
                await store.scope_system(session)
                for source, fresh in sorted(by_source.items()):
                    batch = list(fresh.values())
                    if await self._write(session, self.bronze, source, batch, self._now()):
                        held.extend(batch)
        except Exception as error:
            for source, fresh in sorted(by_source.items()):
                _failed(source, len(fresh), error)
            return
        for item in held:
            self._recorded[item.id] = item.event.occurred_at

    async def _tap_sealed(self, items: Sequence[TapItem]) -> None:
        """The outcomes of sealed items that raised no alert, in one transaction (a
        savepoint per source). Never raises."""
        by_source: dict[str, list[TapItem]] = {}
        for item in items:
            sealed = item.sealed
            if sealed is not None and (sealed.received_at, sealed.item_id) not in self._decided:
                by_source.setdefault(item.connector_id, []).append(item)
        if not by_source:
            return
        held: list[TapItem] = []
        try:
            async with self.sessions() as session, session.begin():
                await store.scope_system(session)
                for source, batch in sorted(by_source.items()):
                    pairs = [(i.sealed, i.outcome, i.reason) for i in batch if i.sealed]
                    if await self._write_outcomes(session, source, pairs):
                        held.extend(batch)
        except Exception as error:
            for source, batch in sorted(by_source.items()):
                _failed(source, len(batch), error)
            return
        for item in held:
            if item.sealed is not None:
                key = (item.sealed.received_at, item.sealed.item_id)
                self._decided[key] = item.event.occurred_at

    @staticmethod
    async def _write_outcomes(
        session: AsyncSession,
        source: str,
        items: Sequence[tuple["SealedRef", BronzeOutcome, str | None]],
    ) -> bool:
        """The outcomes of sealed items in a savepoint of the caller's transaction (step
        ``builtin:detection``); whatever fails is rolled back to the savepoint, counted
        and logged by type. ``True`` once the savepoint held."""
        from vibesoar_layers.sealing import ItemOutcome
        from vibesoar_worker.connectors.notebooks import record_new_outcomes

        await session.flush()
        started = time.perf_counter()
        try:
            async with session.begin_nested():
                written = await record_new_outcomes(
                    session,
                    [
                        ItemOutcome(
                            received_at=sealed.received_at,
                            item_id=sealed.item_id,
                            outcome=outcome,
                            step=BronzeStep.BUILTIN_DETECTION,
                            reason=reason if outcome is BronzeOutcome.REJECTED else None,
                        )
                        for sealed, outcome, reason in items
                    ],
                )
        except Exception as error:
            _failed(source, len(items), error)
            return False
        finally:
            TAP_WRITE_SECONDS.observe(time.perf_counter() - started)
        for item in written:
            TAP_OUTCOMES.labels(source, item.outcome.value).inc()
        return True

    async def _tap_alert(
        self, session: AsyncSession, alert: Alert, tap: AlertTap | None, outcome: BronzeOutcome
    ) -> None:
        """Record the event of ``alert`` in the alert's transaction (a savepoint)."""
        if tap is not None and tap.sealed is not None and not tap.written:
            if (tap.sealed.received_at, tap.sealed.item_id) not in self._decided:
                tap.written = await self._write_outcomes(
                    session, tap.connector_id, [(tap.sealed, outcome, None)]
                )
            return
        if self.bronze is None or tap is None or tap.written:
            return
        item_id = alert_item_id(alert)
        if item_id in self._recorded:
            return
        item = TapItem(item_id, tap.connector_id, tap.event, outcome)
        tap.written = await self._write(session, self.bronze, tap.connector_id, [item], self._now())

    @staticmethod
    async def _write(
        session: AsyncSession,
        writer: BronzeWriter,
        source: str,
        items: Sequence[TapItem],
        received_at: datetime,
    ) -> bool:
        """One ``BronzeWriter.write`` of ``source``'s items in a savepoint of the caller's
        transaction. Whatever fails in it is rolled back to the savepoint, counted and
        logged by type: the tap never fails or changes what the transaction does.
        ``True`` once the savepoint held.

        Pending changes of the caller are flushed outside the savepoint, so an error of
        theirs fails the caller exactly as it would without the tap. An item that does not
        validate is never expected: it is counted and logged by source only, never raised."""
        await session.flush()
        started = time.perf_counter()
        try:
            async with session.begin_nested():
                built: list[BronzeItem] = []
                for item in items:
                    try:
                        built.append(item.bronze(received_at))
                    except ValueError:
                        TAP_DROPPED.labels(source, INVALID_ITEM).inc()
                        log.error("bronze tap item invalid", connector=source)
                written = await writer.write(session, built) if built else WriteReport()
        except Exception as error:
            _failed(source, len(items), error)
            return False
        finally:
            TAP_WRITE_SECONDS.observe(time.perf_counter() - started)
        for outcome, count in written.outcomes.items():
            TAP_ROWS.labels(source, outcome).inc(count)
        if written.bytes:
            TAP_BYTES.labels(source).inc(written.bytes)
        if written.dropped_budget:
            TAP_DROPPED.labels(source, "budget").inc(written.dropped_budget)
        for reason, count in written.skipped.items():
            TAP_DROPPED.labels(source, reason).inc(count)
        return True

    def correlation_keys(self, entity_ids: Sequence[str]) -> list[str]:
        kinds = {k.value for k in self.settings.correlation_kinds}
        return sorted({e for e in entity_ids if entity_kind_of(e) in kinds})

    def _match_signal(
        self, alert: Alert, classification: Classification, entity_ids: Sequence[str]
    ) -> MatchSignal:
        """What the SOC's suppressions read of an alert: as its signal is stored."""
        return match_signal(
            source_id=store.alert_source(alert),
            kind=SignalKind.ALERT,
            severity=SignalSeverity(alert.severity.value),
            title=plain_text(alert.title) or "Alert",
            classification=classification,
            entity_ids=entity_ids,
            category=alert.category,
            rule_id=alert.rule_id,
        )

    async def _suppressed(
        self,
        session: AsyncSession,
        alert: Alert,
        matched: Matched | None,
        canonical: Sequence[str],
        now: datetime,
    ) -> str | None:
        """Close as suppressed when a ``suppress`` match holds and no open case would take
        the alert (SG4): stored as a ``suppressed`` signal with one match row. Returns the
        suppression's id, or ``None`` when the alert goes on to correlation."""
        if matched is None or matched.found.outcome is not SuppressionOutcome.SUPPRESS:
            return None
        open_case = await store.correlated_ticket(
            session, self.correlation_keys(canonical), alert.occurred_at, self.settings.window
        )
        if open_case is not None:
            return None
        suppression = matched.found.suppression_id
        await store.record_alert_signal(
            session,
            alert,
            None,
            self.routing.route(alert).classification,
            now,
            suppression_id=suppression,
        )
        await self._record(session, matched, SuppressionMatchOutcome.SUPPRESSED, alert, None, now)
        return suppression

    async def _record(
        self,
        session: AsyncSession,
        matched: Matched,
        outcome: SuppressionMatchOutcome,
        alert: Alert,
        ticket_id: str | None,
        now: datetime,
    ) -> None:
        await record_match(
            session,
            matched,
            outcome,
            signal_id=store.alert_signal_id(alert),
            external_id=alert.external_id,
            observed_at=alert.occurred_at,
            ticket_id=ticket_id,
            now=now,
        )

    async def ingest(self, alert: Alert, *, tap: AlertTap | None = None) -> IngestOutcome:
        """One alert, one transaction: duplicate, attached to an open incident, or new.
        ``tap``: the event the alert was raised on, recorded in Bronze in the same
        transaction (``emitted``, or ``duplicate`` when a work item already holds it).

        An alert a suppression hid on an earlier round is a duplicate, not a new match. The
        SOC's suppressions (FT-030) decide on the read-only resolution of the entities, so a
        hidden alert creates no entity node and no event. The route is then taken again on
        the resolved alert, as before FT-030. Evidence of a running case is never hidden
        (SG4): a match on an alert that joins an open case is recorded as joined. Without an
        open case, a suppression that would hide the alert saw a case that is gone: the case
        opens, never hidden; any other match downgrades, the incident is created at low."""
        now = self._now()
        label = self._label(alert)
        async with self.sessions() as session, session.begin():
            await store.scope_system(session)
            await store.lock(session)
            existing = await store.ticket_for_alert(session, alert.key)
            if existing is None and alert.key in self.known_alerts:
                existing = await store.existing_ticket(session, self.known_alerts[alert.key])
            if existing is not None:
                await self._tap_alert(session, alert, tap, BronzeOutcome.DUPLICATE)
                return IngestOutcome(
                    alert_key=alert.key, action=IngestAction.DUPLICATE, ticket_id=existing
                )
            hidden_earlier = await store.suppressed_alert(session, alert)
            if hidden_earlier is not None:
                await self._tap_alert(session, alert, tap, BronzeOutcome.DUPLICATE)
                return IngestOutcome(
                    alert_key=alert.key,
                    action=IngestAction.DUPLICATE,
                    suppression_id=hidden_earlier,
                )
            await store.ensure_reference_data(session, self.routing)
            route = self.routing.route(alert)
            matched = None
            if self.suppressions.may_match(store.alert_source(alert)):
                canonical = await store.canonical_refs(session, alert.entity_ids)
                matched = await self.suppressions.decide(
                    session, self._match_signal(alert, route.classification, canonical), now
                )
                hidden_outcome = await self._suppressed(session, alert, matched, canonical, now)
                if hidden_outcome is not None:
                    await self._tap_alert(session, alert, tap, BronzeOutcome.EMITTED)
                    log.info("alert suppressed", alert=alert.key, suppression=hidden_outcome)
                    return IngestOutcome(
                        alert_key=alert.key,
                        action=IngestAction.SUPPRESSED,
                        suppression_id=hidden_outcome,
                    )
            resolved = await store.ensure_entities(session, alert, now)
            entity_ids = list(dict.fromkeys(resolved[e] for e in alert.entity_ids))
            primary = alert.primary_entity_id
            alert = alert.model_copy(
                update={
                    "entity_ids": entity_ids,
                    "primary_entity_id": None if primary is None else resolved[primary],
                }
            )
            keys = self.correlation_keys(entity_ids)
            match = await store.correlated_ticket(
                session, keys, alert.occurred_at, self.settings.window
            )
            route = self.routing.route(alert)
            if match is not None:
                suppression = None if matched is None else matched.found.suppression_id
                await store.attach_alert(
                    session,
                    match.ticket_id,
                    alert,
                    entity_ids=entity_ids,
                    keys=keys,
                    shared=match.shared,
                    via_label=label,
                    now=now,
                    would_suppress=suppression,
                )
                await store.record_alert_signal(
                    session, alert, match.ticket_id, self.routing.default_classification, now
                )
                if matched is not None:
                    await self._record(
                        session,
                        matched,
                        SuppressionMatchOutcome.JOINED_OPEN_CASE,
                        alert,
                        match.ticket_id,
                        now,
                    )
                outcome = IngestOutcome(
                    alert_key=alert.key,
                    action=IngestAction.ATTACHED,
                    ticket_id=match.ticket_id,
                    correlated_on=match.shared,
                    suppression_id=suppression,
                )
            else:
                downgrade = None
                if matched is not None and matched.found.outcome is SuppressionOutcome.SUPPRESS:
                    matched = None
                if matched is not None:
                    downgrade = store.Downgrade(matched.found.suppression_id, route.priority)
                    route = route.model_copy(update={"priority": Priority.LOW})
                ticket_id = await store.create_incident(
                    session,
                    alert,
                    route,
                    entity_ids=entity_ids,
                    keys=keys,
                    via_label=label,
                    now=now,
                    downgraded=downgrade,
                )
                await store.record_alert_signal(
                    session,
                    alert,
                    ticket_id,
                    route.classification,
                    now,
                    suppression_id=None if downgrade is None else downgrade.suppression_id,
                )
                if matched is not None:
                    await self._record(
                        session,
                        matched,
                        SuppressionMatchOutcome.DOWNGRADED,
                        alert,
                        ticket_id,
                        now,
                    )
                outcome = IngestOutcome(
                    alert_key=alert.key,
                    action=IngestAction.CREATED,
                    ticket_id=ticket_id,
                    group_id=route.group_id,
                    suppression_id=None if downgrade is None else downgrade.suppression_id,
                )
            await self._tap_alert(session, alert, tap, BronzeOutcome.EMITTED)
        log.info("alert ingested", alert=alert.key, action=outcome.action, ticket=outcome.ticket_id)
        return outcome


async def _legacy_equivalence(context: "EquivalenceContext") -> "Outputs":
    from vibesoar_worker.detection import runtime

    service = await runtime.get_service()
    return await service.legacy_outputs(context.now)


async def _gold_equivalence(context: "EquivalenceContext") -> "Outputs":
    from vibesoar_worker.detection import runtime

    service = await runtime.get_service()
    alerts = [r for r in await context.gold.records("alerts") if isinstance(r, AlertRecord)]
    events = [
        r for r in await context.gold.records("detection_events") if isinstance(r, SilverEvent)
    ]
    return service.gold_outputs(alerts, events, context.now)


def register_equivalence() -> None:
    """Register the consumer ``detection-alerts`` with the equivalence shadow (NB-034's
    hook, NB-040; idempotent):
    the alerts and the rules' events the poll reads, ``legacy`` against ``gold``, from the
    process's detection service (``runtime.get_service``)."""
    from vibesoar_worker.capability_data.equivalence import Consumer, register

    register(
        Consumer(EQUIVALENCE_CONSUMER, Capability.DETECTION, _legacy_equivalence, _gold_equivalence)
    )
