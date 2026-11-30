"""Correlate stored signals into work items and record the disposition (KN-013).

The signal intake (``vibesoar_worker.signals``) stores every valid item as a signal with
disposition ``new`` and hands it here. Per signal, in one transaction under the
detection lock:

1. **Standing suppression** (KN-013's table, since FT-030 the ``standing`` document of the
   configuration domain ``detection``, ``config/detection/standing.yaml``): a matching
   rule sets ``suppressed`` or ``false_positive``. The signal stays stored and counted. A
   rule must name its severities, never ``high`` or ``critical``; a false-positive rule only
   ``informational`` or ``low``, and it must name its sources and kinds. The loaded
   version decides (``standing_in_force``), else the shipped baseline, which is the table
   of before byte for byte (ADR 0025 S7).
1b. **The SOC's suppressions** (FT-030, ADR 0025, ``detection.suppressions``): an active
   suppression whose scope matches hides the signal (``suppressed``, ``suppressionId``
   set), or lowers the priority of the incident it opens to ``low`` (``downgrade``). Never
   a ``high`` or ``critical`` signal, a reported mail, a canary (it gets its item; the match
   is recorded as ``canary_not_suppressed``), or a signal that joins an open incident (it
   joins, and the match is recorded as ``joined_open_case``, SG4). Every match is one
   ``suppression_matches`` row.
2. **Correlation**: a signal on a device or user that an open incident already holds an
   alert or signal for, within the window (VS-020 rules, ``store.correlated_ticket``),
   joins that incident (``detection.alert_attached``) and becomes ``correlated``.
   **Never upwards:** a signal classified above the incident's classification does not
   join it (it would leak through the incident's activity); it stays ``new``, or opens a
   case of its own at its classification if it escalates.
3. **Escalation**: an alert at or above ``VIBESOAR_DETECTION_ESCALATE_SEVERITY``
   (default ``high``) opens a routed incident (``ticket.created``), ``correlated``.
   Escalations are aggregated: an escalating signal with the same source and signature
   (category, else title), or for network sources the same IP, joins the open incident of
   that signature within the window (linked, without a note per signal). Each source may
   open at most ``VIBESOAR_DETECTION_ESCALATION_BUDGET_PER_HOUR`` incidents an hour; the
   overflow stays ``new`` and is counted (``vibesoar_signals_escalation_overflow_total``).
4. Anything else stays ``new``: unlinked, for triage by the detection teams.

**Canary signals** (``Signal.testing``, LIVE L9: registered by a canary run, every entity
one of that run's canary entities, ``vibesoar_policy.testing.classify_signal``) never mix
with real ones (``vibesoar_policy.testing.may_correlate``): they join only work items
tagged ``testing`` and real signals only real ones. A canary alert or reported mail that
joins nothing opens a canary item: tagged ``testing`` (system scope), in the system team
``knots-canary`` (never an analyst queue), without SLA clocks, never aggregated by
signature (only by its own device and user). **Each canary run reserves its own slot**
(security review LR-4): its registration, written before it injected, is the slot, so a
canary item is never refused for budget and nothing else can use canary slots up. Real
escalation budgets count real items only.

Only signals that join or open a case create entity nodes; the thousands of others a
day only resolve existing aliases, so the entity graph does not fill up with noise.
"""

import hashlib
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Annotated, Literal

import structlog
import yaml
from prometheus_client import Counter
from pydantic import Field, StringConstraints, ValidationError, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.content_tests import CANARY_TEAM_ID
from vibesoar_contracts.enums import Classification, Priority
from vibesoar_contracts.ids import ConnectorId, Slug
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_contracts.suppressions import SuppressionMatchOutcome, SuppressionOutcome
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_db.models import Signal as SignalRow
from vibesoar_db.models import Ticket, TicketTag
from vibesoar_policy.classification import rank
from vibesoar_policy.config.detection.active import standing_in_force
from vibesoar_policy.config.detection.compiled import StandingTable
from vibesoar_policy.suppressions import MatchSignal
from vibesoar_policy.testing import may_correlate
from vibesoar_worker.detection import store
from vibesoar_worker.detection.models import Alert, AlertSeverity
from vibesoar_worker.detection.normalize import known_entities, primary_entity
from vibesoar_worker.detection.routing import RoutingTable, default_routing
from vibesoar_worker.detection.service import DetectionSettings, utcnow
from vibesoar_worker.detection.suppressions import (
    Matched,
    OperationalSuppressions,
    match_signal,
    record_match,
)

log = structlog.get_logger("vibesoar.detection.signals")

SEVERITY_ORDER: tuple[SignalSeverity, ...] = tuple(SignalSeverity)
CORRELATED_KINDS = frozenset({SignalKind.ALERT, SignalKind.REPORTED_MAIL})
"""Kinds that may join an open incident. Events never do; portal reports arrive linked."""

NEVER_SUPPRESSED = frozenset({SignalSeverity.HIGH, SignalSeverity.CRITICAL})
FALSE_POSITIVE_SEVERITIES = frozenset({SignalSeverity.INFORMATIONAL, SignalSeverity.LOW})
HOUR = timedelta(hours=1)

EntityPrefix = Annotated[str, StringConstraints(pattern=r"^[a-z_]+:[^\s/]{0,250}$")]

ESCALATION_OVERFLOW = Counter(
    "vibesoar_signals_escalation_overflow_total",
    "Escalating signals left new because the source's hourly incident budget was used up.",
    ["source"],
)


class EscalationSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_DETECTION_", env_file=".env", extra="ignore", frozen=True
    )

    escalate_severity: SignalSeverity = SignalSeverity.HIGH
    escalation_budget_per_hour: int = Field(default=10, ge=0, le=1000)
    """Incidents a single source may open per hour; further escalations stay ``new``."""
    network_sources: frozenset[str] = frozenset({"fortianalyzer"})
    """Sources whose escalations are also aggregated by IP address."""


@dataclass(frozen=True)
class CorrelationInput:
    """A stored signal plus the normaliser's hints (category, techniques)."""

    id: str
    source_id: str
    external_id: str
    kind: SignalKind
    severity: SignalSeverity
    title: str
    observed_at: datetime
    entity_refs: tuple[str, ...]
    classification: Classification
    category: str | None = None
    techniques: tuple[str, ...] = ()
    testing: bool = False
    """``Signal.testing``: set by the intake through ``classify_signal`` only."""


@dataclass(frozen=True)
class CorrelationResult:
    disposition: SignalDisposition
    ticket_id: str | None = None
    rule_id: str | None = None
    created: bool = False
    suppression_id: str | None = None
    """The SOC suppression that hid the signal, or lowered its incident's priority."""


class Suppression(ContractModel):
    """One rule. Every non-empty criterion must match; an empty one matches anything."""

    id: Slug
    reason: str = Field(min_length=1, max_length=300)
    outcome: Literal["suppressed", "false_positive"] = "suppressed"
    sources: list[ConnectorId] = Field(default_factory=list, max_length=50)
    kinds: list[SignalKind] = Field(default_factory=list)
    severities: list[SignalSeverity] = Field(default_factory=list)
    categories: list[Slug] = Field(default_factory=list, max_length=50)
    entity_prefixes: list[EntityPrefix] = Field(default_factory=list, max_length=50)
    title_prefixes: list[str] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def _bounded(self) -> "Suppression":
        if not self.severities or NEVER_SUPPRESSED & set(self.severities):
            msg = "a suppression names its severities, never high or critical"
            raise ValueError(msg)
        if self.outcome == "false_positive" and (
            not set(self.severities) <= FALSE_POSITIVE_SEVERITIES
            or not self.sources
            or not self.kinds
        ):
            msg = "a false-positive rule names sources and kinds, severities low at most"
            raise ValueError(msg)
        return self

    def matches(self, signal: CorrelationInput) -> bool:
        if signal.severity in NEVER_SUPPRESSED:
            return False
        if self.sources and signal.source_id not in self.sources:
            return False
        if self.kinds and signal.kind not in self.kinds:
            return False
        if self.severities and signal.severity not in self.severities:
            return False
        if self.categories and signal.category not in self.categories:
            return False
        if self.entity_prefixes and not any(
            ref.startswith(prefix) for ref in signal.entity_refs for prefix in self.entity_prefixes
        ):
            return False
        lowered = signal.title.lower()
        return not self.title_prefixes or any(
            lowered.startswith(p.lower()) for p in self.title_prefixes
        )

    @property
    def disposition(self) -> SignalDisposition:
        return SignalDisposition(self.outcome)


class SuppressionTable(ContractModel):
    rules: list[Suppression] = Field(default_factory=list, max_length=500)

    def match(self, signal: CorrelationInput) -> Suppression | None:
        return next((rule for rule in self.rules if rule.matches(signal)), None)


def load_suppressions(text: str) -> SuppressionTable:
    return SuppressionTable.model_validate(yaml.safe_load(text))


@lru_cache(maxsize=8)
def table_of(standing: StandingTable) -> SuppressionTable:
    """The standing rules of a ``detection`` version as KN-013's table: the same JSON."""
    return SuppressionTable.model_validate_json(standing.model_dump_json())


def default_suppressions() -> SuppressionTable:
    """The standing rules in force: the loaded ``detection`` version's, else the shipped
    baseline (``config/detection/standing.yaml``, KN-013's ``suppressions.yaml`` of
    before, byte for byte in its JSON form: ``detection-kn013-standing.json``)."""
    return table_of(standing_in_force())


def escalates(signal: CorrelationInput, threshold: SignalSeverity) -> bool:
    return signal.kind is SignalKind.ALERT and SEVERITY_ORDER.index(
        signal.severity
    ) >= SEVERITY_ORDER.index(threshold)


def to_alert(signal: CorrelationInput, entity_ids: Sequence[str]) -> Alert:
    entities = known_entities(entity_ids)
    return Alert(
        provider=signal.source_id,
        external_id=signal.external_id,
        via=signal.source_id,
        title=signal.title,
        severity=AlertSeverity(signal.severity.value),
        occurred_at=signal.observed_at,
        entity_ids=entities,
        primary_entity_id=primary_entity(entities),
        category=signal.category,
        techniques=list(signal.techniques),
    )


async def set_disposition(
    session: AsyncSession,
    signal_id: str,
    disposition: SignalDisposition,
    ticket_id: str | None = None,
    *,
    suppression_id: str | None = None,
) -> None:
    """Record the outcome of a ``new`` signal (never rewrites a decided one), and the SOC
    suppression that decided it, if one did."""
    values: dict[str, object] = {"disposition": disposition, "ticket_id": ticket_id}
    if suppression_id is not None:
        values["suppression_id"] = suppression_id
    await session.execute(
        update(SignalRow)
        .where(SignalRow.id == signal_id, SignalRow.disposition == SignalDisposition.NEW)
        .values(**values)
    )


async def _canonical(session: AsyncSession, refs: Sequence[str]) -> list[str]:
    """Each ref resolved through ``entity_aliases`` if known (read only)."""
    return await store.canonical_refs(session, refs)


def signature(signal: CorrelationInput) -> str:
    """What "the same detection" means for aggregating escalations: the category the
    product gave it, else a hash of its title."""
    if signal.category:
        return signal.category
    return hashlib.sha256(signal.title.lower().encode()).hexdigest()[:16]


class SignalCorrelator:
    """The signal intake's correlator. ``_suppressions``: a table given by the caller
    (tests); ``None``: the version in force, per signal."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        *,
        settings: DetectionSettings | None = None,
        routing: RoutingTable | None = None,
        suppressions: SuppressionTable | None = None,
        escalation: EscalationSettings | None = None,
        escalate_severity: SignalSeverity | None = None,
        labels: Mapping[str, str] | None = None,
        now: Callable[[], datetime] = utcnow,
        operational: OperationalSuppressions | None = None,
    ) -> None:
        self.sessions = sessions
        self.settings = settings if settings is not None else DetectionSettings()
        self.routing = routing if routing is not None else default_routing()
        self._suppressions = suppressions
        self.operational = operational if operational is not None else OperationalSuppressions()
        self.escalation = escalation if escalation is not None else EscalationSettings()
        self.escalate_severity = (
            escalate_severity
            if escalate_severity is not None
            else self.escalation.escalate_severity
        )
        self.labels = dict(labels or {})
        self._now = now

    def correlation_keys(self, entity_ids: Sequence[str]) -> list[str]:
        kinds = {k.value for k in self.settings.correlation_kinds}
        return sorted({e for e in entity_ids if e.split(":", 1)[0] in kinds})

    def signature_keys(self, signal: CorrelationInput, entity_ids: Sequence[str]) -> list[str]:
        """Keys that aggregate escalations: source plus signature, and the IPs of a
        network source."""
        keys = [f"signature:{signal.source_id}:{signature(signal)}"]
        if signal.source_id in self.escalation.network_sources:
            keys += [f"{signal.source_id}:{e}" for e in entity_ids if e.startswith("ip:")]
        return sorted(keys)

    @property
    def suppressions(self) -> SuppressionTable:
        """The standing rules: the caller's table, else the loaded ``detection`` version's
        (bound per job), else the shipped baseline."""
        return self._suppressions if self._suppressions is not None else default_suppressions()

    def suppression(self, signal: CorrelationInput) -> Suppression | None:
        return self.suppressions.match(signal)

    async def _fits(self, session: AsyncSession, ticket_id: str, signal: CorrelationInput) -> bool:
        """Whether the signal may join the ticket: never upwards in classification, and
        test data and real data never mix (``may_correlate``)."""
        found = await session.scalar(select(Ticket.classification).where(Ticket.id == ticket_id))
        if found is None or rank(signal.classification) > rank(found):
            return False
        tags = await store.ticket_tags(session, ticket_id)
        return may_correlate(signal_testing=signal.testing, ticket_tags=tags)

    async def _within_budget(
        self, session: AsyncSession, source_id: str, now: datetime, *, testing: bool
    ) -> bool:
        """The real budget counts real items only. A ``testing`` signal was registered by
        its canary run before the injection (LR-1): that registration is the run's own
        slot (LR-4), so a canary item is never refused and nothing can use canary slots
        up (look-alikes are real signals and count against the real budget)."""
        if testing:
            return True
        tagged = (
            select(TicketTag.ticket_id)
            .where(TicketTag.ticket_id == Ticket.id, TicketTag.tag_id == TESTING_TAG)
            .exists()
        )
        opened = await session.scalar(
            select(func.count())
            .select_from(Ticket)
            .where(
                Ticket.source == source_id,
                Ticket.created_by == store.SYSTEM_ACTOR_ID,
                Ticket.created_at > now - HOUR,
                ~tagged,
            )
        )
        return int(opened or 0) < self.escalation.escalation_budget_per_hour

    def _match_signal(self, signal: CorrelationInput, entity_ids: Sequence[str]) -> MatchSignal:
        return match_signal(
            source_id=signal.source_id,
            kind=signal.kind,
            severity=signal.severity,
            title=signal.title,
            classification=signal.classification,
            entity_ids=entity_ids,
            category=signal.category,
            testing=signal.testing,
        )

    async def _record(
        self,
        session: AsyncSession,
        matched: Matched | None,
        outcome: SuppressionMatchOutcome,
        signal: CorrelationInput,
        ticket_id: str | None,
        now: datetime,
    ) -> None:
        if matched is None:
            return
        await record_match(
            session,
            matched,
            outcome,
            signal_id=uuid.UUID(signal.id) if _is_uuid(signal.id) else None,
            external_id=signal.external_id,
            observed_at=signal.observed_at,
            ticket_id=ticket_id,
            now=now,
        )

    async def _suppress(
        self,
        session: AsyncSession,
        signal: CorrelationInput,
        matched: Matched,
        now: datetime,
    ) -> CorrelationResult:
        """Close as suppressed (``suppress``): stored, counted, linked to its suppression."""
        suppression = matched.found.suppression_id
        await set_disposition(
            session, signal.id, SignalDisposition.SUPPRESSED, suppression_id=suppression
        )
        await self._record(session, matched, SuppressionMatchOutcome.SUPPRESSED, signal, None, now)
        return CorrelationResult(SignalDisposition.SUPPRESSED, suppression_id=suppression)

    async def _events(self, signal: CorrelationInput) -> CorrelationResult:
        """An event never joins a case: an active suppression hides it, a ``downgrade``
        is recorded only (an event opens nothing), anything else stays ``new``."""
        if not self.operational.may_match(signal.source_id):
            return CorrelationResult(SignalDisposition.NEW)
        now = self._now()
        async with self.sessions() as session, session.begin():
            await store.scope_system(session)
            canonical = await _canonical(session, signal.entity_refs)
            matched = await self.operational.decide(
                session, self._match_signal(signal, canonical), now
            )
            if matched is None:
                return CorrelationResult(SignalDisposition.NEW)
            if matched.found.canary:
                await self._record(
                    session,
                    matched,
                    SuppressionMatchOutcome.CANARY_NOT_SUPPRESSED,
                    signal,
                    None,
                    now,
                )
                return CorrelationResult(SignalDisposition.NEW)
            if matched.found.outcome is SuppressionOutcome.SUPPRESS:
                return await self._suppress(session, signal, matched, now)
            await self._record(
                session, matched, SuppressionMatchOutcome.DOWNGRADED, signal, None, now
            )
        return CorrelationResult(SignalDisposition.NEW)

    async def correlate(self, signal: CorrelationInput) -> CorrelationResult:
        """Correlate one signal with an open case, or open one.

        The SOC's suppressions (FT-030) are decided before correlation and applied once it
        is known whether the signal joins an open case (SG4: then it joins, never hidden).
        A canary always gets its item: that is the path the canary checks. Canaries never
        aggregate by signature, so concurrent canaries of different flows stay apart, each
        on the entities of its own definition. A burst of the same detection is linked to
        its case, without a note each. A downgrade of a signal that opens nothing is still
        recorded, and the incident a downgrade opens is at low priority. A canary's incident
        never goes to an analyst queue (LIVE L9)."""
        rule = self.suppression(signal)
        if rule is not None:
            async with self.sessions() as session, session.begin():
                await store.scope_system(session)
                await set_disposition(session, signal.id, rule.disposition)
            return CorrelationResult(rule.disposition, rule_id=rule.id)
        if signal.kind not in CORRELATED_KINDS:
            if signal.kind is SignalKind.EVENT:
                return await self._events(signal)
            return CorrelationResult(SignalDisposition.NEW)
        try:
            alert = to_alert(signal, signal.entity_refs)
        except ValidationError:
            log.warning("signal not correlated", source=signal.source_id, reason="alert_model")
            return CorrelationResult(SignalDisposition.NEW)
        now = self._now()
        label = self.labels.get(signal.source_id, signal.source_id)
        async with self.sessions() as session, session.begin():
            await store.scope_system(session)
            await store.lock(session)
            existing = await store.ticket_for_alert(session, alert.key)
            if existing is not None:
                if not await self._fits(session, existing, signal):
                    return CorrelationResult(SignalDisposition.NEW)
                await set_disposition(session, signal.id, SignalDisposition.CORRELATED, existing)
                return CorrelationResult(SignalDisposition.CORRELATED, existing)
            canonical = await _canonical(session, alert.entity_ids)
            matched = (
                await self.operational.decide(session, self._match_signal(signal, canonical), now)
                if self.operational.may_match(signal.source_id)
                else None
            )
            keys = self.correlation_keys(canonical)
            escalate = signal.testing or escalates(signal, self.escalate_severity)
            aggregate = (
                self.signature_keys(signal, canonical) if escalate and not signal.testing else []
            )
            match = await store.correlated_ticket(
                session, keys, alert.occurred_at, self.settings.window, testing=signal.testing
            )
            if match is not None and not await self._fits(session, match.ticket_id, signal):
                match = None
            if match is None and escalate:
                same_detection = await store.correlated_ticket(
                    session,
                    aggregate,
                    alert.occurred_at,
                    self.settings.window,
                    testing=signal.testing,
                )
                if same_detection is not None and await self._fits(
                    session, same_detection.ticket_id, signal
                ):
                    await set_disposition(
                        session, signal.id, SignalDisposition.CORRELATED, same_detection.ticket_id
                    )
                    await self._record(
                        session,
                        matched,
                        SuppressionMatchOutcome.CANARY_NOT_SUPPRESSED
                        if matched is not None and matched.found.canary
                        else SuppressionMatchOutcome.JOINED_OPEN_CASE,
                        signal,
                        same_detection.ticket_id,
                        now,
                    )
                    return CorrelationResult(SignalDisposition.CORRELATED, same_detection.ticket_id)
            hide = matched is not None and not matched.found.canary
            if match is None and hide and matched is not None:
                if matched.found.outcome is SuppressionOutcome.SUPPRESS:
                    return await self._suppress(session, signal, matched, now)
                if not escalate:
                    await self._record(
                        session, matched, SuppressionMatchOutcome.DOWNGRADED, signal, None, now
                    )
            if match is None and not escalate:
                return CorrelationResult(SignalDisposition.NEW)
            if match is None and not await self._within_budget(
                session, signal.source_id, now, testing=signal.testing
            ):
                ESCALATION_OVERFLOW.labels(signal.source_id).inc()
                log.warning("escalation budget used up", source=signal.source_id)
                if hide:
                    await self._record(
                        session, matched, SuppressionMatchOutcome.DOWNGRADED, signal, None, now
                    )
                return CorrelationResult(SignalDisposition.NEW)
            resolved = await store.ensure_entities(session, alert, now)
            entity_ids = list(dict.fromkeys(resolved[e] for e in alert.entity_ids))
            primary = alert.primary_entity_id
            alert = alert.model_copy(
                update={
                    "entity_ids": entity_ids,
                    "primary_entity_id": None if primary is None else resolved[primary],
                }
            )
            keys = sorted({*self.correlation_keys(entity_ids), *aggregate})
            downgraded: str | None = None
            if match is not None:
                await store.attach_alert(
                    session,
                    match.ticket_id,
                    alert,
                    entity_ids=entity_ids,
                    keys=keys,
                    shared=match.shared,
                    via_label=label,
                    now=now,
                    would_suppress=matched.found.suppression_id if hide and matched else None,
                )
                ticket_id, created = match.ticket_id, False
                outcome = SuppressionMatchOutcome.JOINED_OPEN_CASE
            else:
                await store.ensure_reference_data(session, self.routing)
                route = self.routing.route(alert)
                if rank(signal.classification) > rank(route.classification):
                    route = route.model_copy(update={"classification": signal.classification})
                if signal.testing:
                    route = route.model_copy(update={"group_id": CANARY_TEAM_ID})
                downgrade = None
                if hide and matched is not None:
                    downgrade = store.Downgrade(matched.found.suppression_id, route.priority)
                    route = route.model_copy(update={"priority": Priority.LOW})
                    downgraded = downgrade.suppression_id
                ticket_id = await store.create_incident(
                    session,
                    alert,
                    route,
                    entity_ids=entity_ids,
                    keys=keys,
                    via_label=label,
                    now=now,
                    tags=(TESTING_TAG,) if signal.testing else (),
                    downgraded=downgrade,
                )
                created = True
                outcome = SuppressionMatchOutcome.DOWNGRADED
            await set_disposition(
                session,
                signal.id,
                SignalDisposition.CORRELATED,
                ticket_id,
                suppression_id=downgraded,
            )
            if matched is not None:
                await self._record(
                    session,
                    matched,
                    SuppressionMatchOutcome.CANARY_NOT_SUPPRESSED
                    if matched.found.canary
                    else outcome,
                    signal,
                    ticket_id,
                    now,
                )
        log.info(
            "signal correlated",
            source=signal.source_id,
            signal=signal.id,
            ticket=ticket_id,
            created=created,
            testing=signal.testing,
        )
        return CorrelationResult(
            SignalDisposition.CORRELATED, ticket_id, created=created, suppression_id=downgraded
        )


def _is_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True
