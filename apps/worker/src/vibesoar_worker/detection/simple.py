"""KNOTS Simple Detection (SM-013, ADR 0016): the built-in rules as a decision flow.

With the step provider ``builtin`` for (``detection``, ``detect``), the VS-020 poll reads
the events of the connectors and kinds the rules read (``rule_sources``) and asks the
decision point ``detection_rules`` about each event once:

1. **Input.** One :class:`~vibesoar_contracts.decisions.DecisionInput` per event, subject
   ``signal:<connector>:<event id>`` (:func:`subject_of`), context :func:`context_of`:
   ``sourceId``, ``kind``, ``eventId``, ``occurredAt``, ``entityRefs`` and the event's
   ``payload``. Events of other connectors or kinds are never sent.
2. **Decision.** The worker's decision task runs the PROD version of
   ``flows/simple-detection`` (the Sigma subset in the notebook, the rules in its
   parameters cell) on the pending batch; without a promoted flow, or when its run fails,
   the **KNOTS default** decides: the packaged rules (``rules/*.yaml``) through
   :class:`~vibesoar_worker.detection.sigma.SigmaRunner`, as before SM-013
   (:func:`default_detections`, registered in ``decision_spec.py``).
3. **Detections feed correlation as before.** A later poll finds the finished decision
   and turns each ``DetectionRecord`` into an :class:`~vibesoar_worker.detection.models.
   Alert` (:func:`alert_of`): provider ``builtin``, the same alert id as before
   (``<rule>:<connector>:<event id>``), category ``detection`` (there is no
   ``SignalKind.detection``; the stored signal is an ``alert``), the decision's id and
   producing flow version. :meth:`DetectionService.ingest` deduplicates, correlates and
   routes it exactly like any alert.

**What a flow cannot change:** which events it sees (``rule_sources``, KNOTS
configuration), the alert id, the event time, the routing capability (the packaged
rule's, else ``detection``) and the entities: a detection names at most the entities of
its own event (others are dropped), so a flow cannot pull an alert into another case.

**Volume** (the poll runs every 2 s over a 2 h lookback): the decisions of the poll's
events are read with one query per 500 subjects; only events without any decision are
requested, at most ``decision_requests_per_poll`` (200) per poll, oldest first, in one
transaction; the poll never waits for a kernel. The decision task decides
``VIBESOAR_DECISIONS_BATCH`` (50) requests per flow run, under the flow sandbox's run
timeout (``VIBESOAR_FLOWS_RUN_TIMEOUT_SECONDS``, 90 s); the minute sweep is the
backstop. A context over 64 KiB cannot be a decision input: the KNOTS default evaluates
that event in the poll and it is counted (``vibesoar_detection_simple_oversized_total``).

**The Gold read** (NB-040): with Detection's switch on ``gold``, the events of the rules'
sources whose Silver carries events reach the rules as their Gold record
``detection.detection_events`` (:func:`gold_event`), read by the detection poll: Defender
for Endpoint's (a home source) and Entra ID's (Identity's, the contract's Silver input of
``events``, NB2), so every packaged rule reads Gold. Everything below is unchanged.

**The Bronze tap** (LAYERS L17, LY-023): :meth:`SimpleDetection.assess` also says which
event each alert was raised on and which events are finished without an alert (``quiet``)
or with a failed decision, so the detection poll records them in Bronze. It changes
nothing it decides: :meth:`SimpleDetection.alerts` is its alerts, as before.

Logs and metrics carry ids and counts, never payload values (NFR-07).
"""

import hashlib
import re
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from functools import cache
from typing import Final

import structlog
from prometheus_client import Counter
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.decisions import (
    Decision,
    DecisionInput,
    DecisionStatus,
    DetectionRecord,
)
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.ids import SLUG_PATTERN
from vibesoar_contracts.signals import SignalSeverity
from vibesoar_contracts.silver import SilverEvent
from vibesoar_worker.detection.models import BUILTIN, Alert, AlertSeverity
from vibesoar_worker.detection.normalize import known_entities, primary_entity, techniques
from vibesoar_worker.detection.sigma import SigmaRunner, alert_external_id, packaged_rules

log = structlog.get_logger("vibesoar.detection.simple")

POINT: Final = DecisionPoint.DETECTION_RULES
FLOW_ID: Final = "simple-detection"
DETECTION_CATEGORY: Final = "detection"
"""The category of every alert KNOTS Simple Detection raises (no ``SignalKind.detection``
exists; the stored signal is an ``alert``)."""
MAX_ENTITY_REFS: Final = 50
"""``DetectionRecord.entityRefs`` holds at most 50."""
MAX_TITLE: Final = 200
SUBJECT_KEY: Final = re.compile(r"^[^\s/]{1,240}$")
QUERY_CHUNK: Final = 500
FINISHED: Final = frozenset({DecisionStatus.DECIDED, DecisionStatus.FALLBACK})
_SLUG: Final = re.compile(SLUG_PATTERN)

REQUESTED: Final = Counter(
    "vibesoar_detection_simple_requests_total",
    "Detection decisions requested by the built-in detection poll.",
)
DEFERRED: Final = Counter(
    "vibesoar_detection_simple_deferred_total",
    "Events a poll left for the next one because its request budget was used up "
    "(counted on every poll that leaves them).",
)
OVERSIZED: Final = Counter(
    "vibesoar_detection_simple_oversized_total",
    "Events whose context exceeds a decision input, evaluated by the KNOTS default in the "
    "poll (counted on every poll that reads them).",
)
DROPPED: Final = Counter(
    "vibesoar_detection_simple_dropped_total",
    "Detections that could not become an alert (rule id or record), and entities a "
    "detection named outside its own event.",
    ["reason"],
)


def subject_of(connector_id: str, event_id: str) -> str:
    """``signal:<connector>:<event id>``; a hash of the event id when it does not fit."""
    key = f"{connector_id}:{event_id}"
    if SUBJECT_KEY.match(key):
        return f"signal:{key}"
    return f"signal:{connector_id}:sha256-{hashlib.sha256(event_id.encode()).hexdigest()[:40]}"


def context_of(connector_id: str, event: ConnectorEvent) -> dict[str, JsonValue]:
    """What the flow sees of one event (KNOTS builds it; the flow sees nothing else)."""
    refs: list[JsonValue] = list(known_entities(event.entity_ids)[:MAX_ENTITY_REFS])
    return {
        "sourceId": connector_id,
        "kind": event.kind,
        "eventId": event.id,
        "occurredAt": event.occurred_at.isoformat(),
        "entityRefs": refs,
        "payload": dict(event.payload),
    }


def gold_event(record: SilverEvent) -> ConnectorEvent:
    """The event a Gold ``detection.detection_events`` record describes (NB-040): what the
    rules read of it with Detection's switch on ``gold``. The record is the Silver event
    as :func:`context_of` builds it (its entities known kinds only, at most 50)."""
    return ConnectorEvent(
        id=record.event_id,
        kind=record.kind,
        occurred_at=record.occurred_at,
        entity_ids=list(record.entity_refs),
        payload=dict(record.payload),
    )


def event_of(context: Mapping[str, JsonValue]) -> tuple[str, ConnectorEvent] | None:
    """The connector and event a context describes, or ``None`` if it is not one."""
    source, event_id, kind = context.get("sourceId"), context.get("eventId"), context.get("kind")
    at = context.get("occurredAt")
    refs, payload = context.get("entityRefs", []), context.get("payload", {})
    if not (
        isinstance(source, str)
        and isinstance(event_id, str)
        and isinstance(kind, str)
        and isinstance(at, str)
        and isinstance(refs, list)
        and isinstance(payload, dict)
    ):
        return None
    try:
        event = ConnectorEvent(
            id=event_id,
            kind=kind,
            occurred_at=datetime.fromisoformat(at),
            entity_ids=[r for r in refs if isinstance(r, str)],
            payload=payload,
        )
    except (ValidationError, ValueError):
        return None
    return source, event


@cache
def default_runner() -> SigmaRunner:
    """The packaged rules (``rules/*.yaml``): the KNOTS default of ``detection_rules``."""
    return SigmaRunner(packaged_rules())


@cache
def rule_capabilities() -> Mapping[str, Capability]:
    """Routing capability per packaged rule id; a flow's own rules route as detection."""
    return {c.rule.id: c.rule.capability for c in default_runner().rules}


def default_sources() -> frozenset[str]:
    """``<connector>/<kind>`` the packaged rules read."""
    return frozenset(
        f"{c.rule.logsource.product}/{c.rule.logsource.category}" for c in default_runner().rules
    )


def record_of(alert: Alert, subject: str) -> DetectionRecord:
    if alert.rule_id is None:
        msg = "a rule alert names its rule"
        raise ValueError(msg)
    return DetectionRecord(
        rule_id=alert.rule_id,
        subject=subject,
        severity=SignalSeverity(alert.severity.value),
        title=alert.title[:MAX_TITLE],
        entity_refs=list(alert.entity_ids[:MAX_ENTITY_REFS]),
        techniques=list(alert.techniques[:20]),
    )


def evaluate_default(
    subject: str, connector_id: str, event: ConnectorEvent
) -> list[DetectionRecord]:
    return [record_of(a, subject) for a in default_runner().evaluate(event, connector_id)]


def default_detections(item: DecisionInput) -> tuple[DetectionRecord, ...] | None:
    """The KNOTS default (S4): the packaged rules on the input's event; ``None`` (the
    decision fails) when the context does not describe an event."""
    found = event_of(item.context)
    if found is None:
        return None
    connector_id, event = found
    return tuple(evaluate_default(item.subject, connector_id, event))


def alert_of(
    detection: DetectionRecord,
    connector_id: str,
    event: ConnectorEvent,
    decision: Decision | None = None,
) -> Alert | None:
    """The alert of one detection on ``event``, or ``None`` (counted) if it cannot be one."""
    if not _SLUG.match(detection.rule_id):
        DROPPED.labels("rule_id").inc()
        return None
    own = set(known_entities(event.entity_ids))
    entities = [e for e in dict.fromkeys(detection.entity_refs) if e in own]
    if len(entities) < len(set(detection.entity_refs)):
        DROPPED.labels("foreign_entity").inc()
    try:
        return Alert(
            provider=BUILTIN,
            external_id=alert_external_id(detection.rule_id, connector_id, event.id),
            via=connector_id,
            capability=rule_capabilities().get(detection.rule_id, Capability.DETECTION),
            title=detection.title,
            severity=AlertSeverity(detection.severity.value),
            occurred_at=event.occurred_at,
            entity_ids=entities,
            primary_entity_id=primary_entity(entities),
            category=DETECTION_CATEGORY,
            techniques=techniques(detection.techniques),
            rule_id=detection.rule_id,
            decision_id=None if decision is None else decision.id,
            decided_by=None if decision is None else decision.decided_by,
            fallback_reason=None if decision is None else decision.fallback_reason,
        )
    except ValidationError:
        DROPPED.labels("record").inc()
        return None


Defer = Callable[[DecisionPoint], Awaitable[bool]]


async def _defer(point: DecisionPoint) -> bool:
    from vibesoar_worker.flows import decisions

    return await decisions.defer(point)


Sourced = tuple[str, ConnectorEvent]
"""A connector id and one of its events."""


@dataclass(frozen=True)
class Assessment:
    """What one poll found about the events of the rules' log sources.

    ``alerts`` as :meth:`SimpleDetection.alerts` returns them; ``sources``: the event each
    alert was raised on, by alert key; ``quiet``: events whose decision is finished without
    an alert; ``failed``: events whose decision failed. An event still pending, or left
    for the next poll by the request budget, is in none of them. The detection poll's
    Bronze tap reads it (LAYERS L17, LY-023); nothing else does.
    """

    alerts: list[Alert] = field(default_factory=list)
    sources: dict[str, Sourced] = field(default_factory=dict)
    quiet: list[Sourced] = field(default_factory=list)
    failed: list[Sourced] = field(default_factory=list)


@dataclass
class SimpleDetection:
    """Requests the detection decisions of a poll's events and reads them back."""

    sessions: async_sessionmaker[AsyncSession]
    now: Callable[[], datetime]
    sources: frozenset[str]
    """``<connector>/<kind>`` sent to the decision (``DetectionSettings.rule_sources``)."""
    requests_per_poll: int = 200
    defer: Defer = _defer

    @property
    def connectors(self) -> list[str]:
        """The connectors the poll reads for the rules, sorted."""
        return sorted({s.split("/", 1)[0] for s in self.sources})

    def reads(self, connector_id: str, kind: str) -> bool:
        return f"{connector_id}/{kind}" in self.sources

    async def alerts(self, events: Iterable[Sourced]) -> list[Alert]:
        """The alerts of every event decided so far; requests the undecided ones."""
        return (await self.assess(events)).alerts

    async def assess(self, events: Iterable[Sourced]) -> Assessment:
        """:meth:`alerts`, with the event of each alert and the events finished without
        one (:class:`Assessment`, for the Bronze tap)."""
        by_subject: dict[str, Sourced] = {}
        for connector_id, event in sorted(events, key=lambda pair: pair[1].occurred_at):
            by_subject.setdefault(subject_of(connector_id, event.id), (connector_id, event))
        if not by_subject:
            return Assessment()
        try:
            found = await self._decisions(list(by_subject))
            missing = [s for s in by_subject if s not in found]
            evaluated, requested = await self._request(missing, by_subject)
        except SQLAlchemyError as error:
            log.error("detection decisions unavailable", error=type(error).__name__)
            return Assessment()
        assessment = Assessment()

        def settle(subject: str, raised: list[Alert]) -> None:
            assessment.alerts.extend(raised)
            for alert in raised:
                assessment.sources.setdefault(alert.key, by_subject[subject])
            if not raised:
                assessment.quiet.append(by_subject[subject])

        for subject, raised in evaluated.items():
            settle(subject, raised)
        for subject, decision in found.items():
            if decision.status is DecisionStatus.FAILED:
                assessment.failed.append(by_subject[subject])
            if decision.status not in FINISHED:
                continue
            connector_id, event = by_subject[subject]
            alerts: list[Alert] = []
            for detection in decision.detections:
                alert = alert_of(detection, connector_id, event, decision)
                if alert is not None:
                    alerts.append(alert)
            settle(subject, alerts)
        if requested or any(d.status is DecisionStatus.PENDING for d in found.values()):
            await self.defer(POINT)
        return assessment

    async def _decisions(self, subjects: Sequence[str]) -> dict[str, Decision]:
        """The stored decisions of ``subjects``; a stored record that no longer validates
        is counted as dropped and left out."""
        from vibesoar_db import models as db
        from vibesoar_worker.flows.decisions import decision_of

        found: dict[str, Decision] = {}
        async with self.sessions() as session, session.begin():
            for start in range(0, len(subjects), QUERY_CHUNK):
                chunk = subjects[start : start + QUERY_CHUNK]
                rows = await session.scalars(
                    select(db.Decision)
                    .where(
                        db.Decision.point == POINT,
                        db.Decision.testing.is_(False),
                        db.Decision.subject.in_(chunk),
                    )
                    .order_by(db.Decision.requested_at, db.Decision.id)
                )
                for row in rows:
                    try:
                        decision = decision_of(row)
                    except ValidationError:
                        DROPPED.labels("record").inc()
                        continue
                    found[row.subject] = decision
        return found

    async def _request(
        self, missing: Sequence[str], by_subject: Mapping[str, Sourced]
    ) -> tuple[dict[str, list[Alert]], int]:
        """Request up to the budget; oversized events are evaluated by the default here
        (their alerts by subject, in request order)."""
        from vibesoar_worker.flows.decisions import DecisionRequestError, request

        evaluated: dict[str, list[Alert]] = {}
        requested = 0
        if not missing:
            return evaluated, requested
        now = self.now()
        async with self.sessions() as session, session.begin():
            for subject in missing:
                if requested >= self.requests_per_poll:
                    DEFERRED.inc(len(missing) - requested)
                    break
                connector_id, event = by_subject[subject]
                try:
                    await request(session, POINT, subject, context_of(connector_id, event), now=now)
                except DecisionRequestError:
                    OVERSIZED.inc()
                    alerts = evaluated.setdefault(subject, [])
                    for detection in evaluate_default(subject, connector_id, event):
                        alert = alert_of(detection, connector_id, event)
                        if alert is not None:
                            alerts.append(alert)
                    continue
                requested += 1
        if requested:
            REQUESTED.inc(requested)
            log.info("detection decisions requested", count=requested)
        return evaluated, requested
