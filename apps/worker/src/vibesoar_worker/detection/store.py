"""Database side of detection: reference data, deduplication, correlation and writes.

There is no alerts table yet. Every ingested alert is recorded as exactly one outbox event
on its ticket (``ticket.created`` for the first alert, ``detection.alert_attached`` for the
following ones), carrying ``alertKey``, ``alertOccurredAt`` and ``correlationKeys``. The
outbox is append-only for ``app_rw`` (migration 0007), so it doubles as the durable record
that deduplication and correlation read. Payloads hold ids only, never alert titles.
"""

import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from pydantic import JsonValue
from sqlalchemy import bindparam, func, select, text
from sqlalchemy.dialects.postgresql import ARRAY, insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.types import String

from vibesoar_contracts.decisions import SIMPLE_NAMES
from vibesoar_contracts.enums import Capability, Classification, EntityKind, Priority, TicketType
from vibesoar_contracts.ids import TICKET_PREFIX, entity_kind_of
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_contracts.tags import TESTING_TAG
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db.models import (
    AssignmentGroup,
    Entity,
    EntityAlias,
    OutboxEvent,
    Signal,
    Ticket,
    TicketSlaClock,
    TicketTag,
    User,
    ticket_number_seq,
)
from vibesoar_db.rls import apply_system_scope
from vibesoar_worker.detection import sla
from vibesoar_worker.detection.models import BUILTIN, Alert
from vibesoar_worker.detection.routing import Route, RoutingTable
from vibesoar_worker.detection.text import plain_text

BUILTIN_NAME = SIMPLE_NAMES[Capability.DETECTION]
SYSTEM_ACTOR_ID = "vibesoar"
"""``created_by`` and outbox actor of everything detection writes. A ``users`` row without
roles and inactive, so it can never be assigned, mentioned or log in."""
SYSTEM_ACTOR_NAME = "KNOTS"


@dataclass(frozen=True)
class Downgrade:
    """A SOC suppression lowered the priority of the incident an alert opens."""

    suppression_id: str
    priority_before: Priority


SEVERE_PRIORITIES = (Priority.HIGH, Priority.CRITICAL)
SEVERE_ALERTS = frozenset({"high", "critical"})
"""A later true positive (ADR 0025 S4): an incident or alert at ``high`` or above."""

TICKET_CREATED = "ticket.created"
ALERT_ATTACHED = "detection.alert_attached"
ENTITY_UPSERTED = "entity.upserted"
ALERT_EVENTS = (TICKET_CREATED, ALERT_ATTACHED)

LOCK_KEY = "vibesoar.detection"
"""Advisory lock: one correlation decision at a time, across all worker processes."""

INCIDENT = TicketType.INCIDENT
CLOSED_STATES = ("resolved",)
"""Incident states that no longer take new alerts; a later alert opens a new incident."""

_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|~!#])")


def escape(value: str) -> str:
    """Producer text is plain text in markdown: no links, emphasis or HTML."""
    return _MD_SPECIAL.sub(r"\\\1", " ".join(value.split()))


def code(value: str) -> str:
    """An identifier as a code span; escaped plain text if it contains a backtick."""
    flat = " ".join(value.split())
    return escape(flat) if "`" in flat else f"`{flat}`"


async def scope_system(session: AsyncSession) -> None:
    """Detection is a system writer: it must see every ticket and its own ticket-less
    events (``entity.upserted``), also under row level security (system scope)."""
    await apply_system_scope(session)


async def lock(session: AsyncSession) -> None:
    await session.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": LOCK_KEY})


async def ensure_reference_data(session: AsyncSession, routing: RoutingTable) -> None:
    """The system actor and the routing groups. Existing rows are never changed."""
    await session.execute(
        insert(User)
        .values(id=SYSTEM_ACTOR_ID, display_name=SYSTEM_ACTOR_NAME, roles=[], active=False)
        .on_conflict_do_nothing()
    )
    await session.execute(
        insert(AssignmentGroup)
        .values(
            [
                {"id": g.id, "name": g.name, "capability": g.capability, "topic": g.topic}
                for g in routing.groups
            ]
        )
        .on_conflict_do_nothing()
    )


async def ensure_entities(session: AsyncSession, alert: Alert, now: datetime) -> dict[str, str]:
    """Map each alert entity to its canonical node, creating unknown ones.

    Same rules as ``vibesoar_api.entities.upsert_entity`` for what detection knows: ids and
    aliases are lower case ``<kind>:<value>``, a known alias resolves to its node, the
    reporting connector is added to ``sources`` once, one ``entity.upserted`` event per
    change without attribute values.
    """
    resolved: dict[str, str] = {}
    for entity_id in alert.entity_ids:
        canonical = await session.scalar(
            select(EntityAlias.entity_id).where(EntityAlias.alias == entity_id)
        )
        if canonical is None:
            canonical = await session.scalar(select(Entity.id).where(Entity.id == entity_id))
        if canonical is None:
            created = await session.scalar(
                insert(Entity)
                .values(
                    id=entity_id,
                    kind=EntityKind(entity_kind_of(entity_id)),
                    display_name=entity_id.split(":", 1)[1][:300],
                    attributes={},
                    sources=[alert.via],
                )
                .on_conflict_do_nothing(index_elements=[Entity.id])
                .returning(Entity.id)
            )
            aliases = await session.scalars(
                insert(EntityAlias)
                .values(alias=entity_id, entity_id=entity_id, source=alert.via)
                .on_conflict_do_nothing(index_elements=[EntityAlias.alias])
                .returning(EntityAlias.alias)
            )
            added = len(list(aliases))
            if created is not None or added:
                _emit_entity(
                    session, entity_id, alert.via, created=created is not None, added=added
                )
            canonical = entity_id
        else:
            row = await session.scalar(
                select(Entity).where(Entity.id == canonical).with_for_update()
            )
            if row is not None and alert.via not in row.sources:
                row.sources = [*row.sources, alert.via]
                row.updated_at = now
                _emit_entity(session, canonical, alert.via, created=False, added=0)
        resolved[entity_id] = canonical
    await session.flush()
    return resolved


def _emit_entity(
    session: AsyncSession, entity_id: str, source: str, *, created: bool, added: int
) -> None:
    session.add(
        OutboxEvent(
            event_type=ENTITY_UPSERTED,
            aggregate_type="entity",
            aggregate_id=entity_id,
            actor_id=SYSTEM_ACTOR_ID,
            payload={"source": source, "created": created, "aliasesAdded": added},
        )
    )


async def ticket_for_alert(session: AsyncSession, alert_key: str) -> str | None:
    """The ticket that already holds this alert, if any."""
    found = await session.scalar(
        text(
            "SELECT aggregate_id FROM outbox "
            "WHERE aggregate_type = 'ticket' AND event_type IN :types "
            "AND payload->>'alertKey' = :key ORDER BY id LIMIT 1"
        ).bindparams(bindparam("types", expanding=True)),
        {"types": list(ALERT_EVENTS), "key": alert_key},
    )
    return None if found is None else str(found)


async def ticket_tags(session: AsyncSession, ticket_id: str) -> frozenset[str]:
    """The tag IDs of a work item (system scope sees every ticket's tags)."""
    rows = await session.scalars(select(TicketTag.tag_id).where(TicketTag.ticket_id == ticket_id))
    return frozenset(str(t) for t in rows)


async def existing_ticket(session: AsyncSession, ticket_id: str) -> str | None:
    """``ticket_id`` if that ticket exists (a seeded ticket that holds a known alert)."""
    found = await session.scalar(select(Ticket.id).where(Ticket.id == ticket_id))
    return None if found is None else str(found)


@dataclass(frozen=True)
class Correlation:
    ticket_id: str
    shared: list[str]


async def correlated_ticket(
    session: AsyncSession,
    keys: Sequence[str],
    at: datetime,
    window: timedelta,
    *,
    testing: bool = False,
) -> Correlation | None:
    """The open incident with an alert on one of ``keys`` within ``window`` of ``at``.

    The window slides: every attached alert extends it. With several candidates the one
    whose alert is closest in time wins. Only incidents whose ``testing`` tag matches
    ``testing`` are candidates (``vibesoar_policy.testing.may_correlate``, LIVE L9): a
    canary signal joins only canary items, a real one only real ones.
    """
    if not keys:
        return None
    statement = text(
        "SELECT o.aggregate_id, o.payload->'correlationKeys' AS keys, "
        "abs(extract(epoch FROM CAST(o.payload->>'alertOccurredAt' AS timestamptz) - :at)) "
        "AS distance "
        "FROM outbox o JOIN tickets t ON t.id = o.aggregate_id "
        "WHERE o.aggregate_type = 'ticket' AND o.event_type IN :types "
        "AND o.payload ? 'alertKey' "
        "AND o.payload->'correlationKeys' ?| :keys "
        "AND CAST(o.payload->>'alertOccurredAt' AS timestamptz) BETWEEN :low AND :high "
        "AND t.type = :ticket_type AND t.state NOT IN :closed "
        "AND EXISTS (SELECT 1 FROM ticket_tags tt WHERE tt.ticket_id = t.id "
        "AND tt.tag_id = :testing_tag) = :testing "
        "ORDER BY distance, o.id DESC LIMIT 1"
    ).bindparams(
        bindparam("types", expanding=True),
        bindparam("closed", expanding=True),
        bindparam("keys", type_=ARRAY(String)),
    )
    row = (
        await session.execute(
            statement,
            {
                "types": list(ALERT_EVENTS),
                "closed": list(CLOSED_STATES),
                "keys": list(keys),
                "at": at,
                "low": at - window,
                "high": at + window,
                "ticket_type": INCIDENT.value,
                "testing_tag": TESTING_TAG,
                "testing": testing,
            },
        )
    ).first()
    if row is None:
        return None
    ticket_id, stored = str(row[0]), row[1]
    stored_keys = {str(k) for k in stored} if isinstance(stored, list) else set()
    return Correlation(ticket_id=ticket_id, shared=sorted(stored_keys & set(keys)))


def _alert_fields(
    alert: Alert, entity_ids: Sequence[str], keys: Sequence[str], via_label: str
) -> dict[str, JsonValue]:
    """The alert's fields of a detection event. An alert of KNOTS Simple Detection (S6)
    names which flow version decided, or why the default did."""
    fields: dict[str, JsonValue] = {
        "object": alert.external_id,
        "via": "detection" if alert.provider == BUILTIN else alert.via,
        "viaLabel": via_label,
        "alertKey": alert.key,
        "alertProvider": alert.provider,
        "alertId": alert.external_id,
        "alertSeverity": alert.severity.value,
        "alertOccurredAt": alert.occurred_at.isoformat(),
        "connectorId": alert.via,
        "entityIds": list(entity_ids),
        "correlationKeys": list(keys),
    }
    if alert.primary_entity_id is not None:
        fields["entityRef"] = alert.primary_entity_id
    if alert.rule_id is not None:
        fields["ruleId"] = alert.rule_id
    if alert.decision_id is not None:
        fields["decisionId"] = str(alert.decision_id)
        fields["decidedBy"] = (
            None if alert.decided_by is None else alert.decided_by.model_dump(mode="json")
        )
        fields["fallbackReason"] = (
            None if alert.fallback_reason is None else alert.fallback_reason.value
        )
    return fields


def decided_by(alert: Alert) -> str | None:
    """ "KNOTS Simple Detection, flow `simple-detection` v3", or the KNOTS default."""
    if alert.decision_id is None:
        return None
    if alert.decided_by is not None:
        ref = alert.decided_by
        return f"{BUILTIN_NAME}, flow {code(ref.flow_id)} v{ref.version}"
    reason = alert.fallback_reason.value if alert.fallback_reason is not None else "-"
    return f"{BUILTIN_NAME}, the KNOTS default ({code(reason)})"


def description(alert: Alert, via_label: str) -> str:
    lines = [
        f"Alert {code(alert.external_id)} from {escape(via_label)}, "
        f"severity {alert.severity.value}.",
        "",
        f"- Detected: {alert.occurred_at.isoformat()}",
    ]
    if alert.category:
        lines.append(f"- Category: {escape(alert.category)}")
    if alert.techniques:
        lines.append(f"- MITRE ATT&CK: {', '.join(alert.techniques)}")
    if alert.rule_id:
        lines.append(f"- Rule: {code(alert.rule_id)}")
    producer = decided_by(alert)
    if producer is not None:
        lines.append(f"- Decided by: {producer}")
    if alert.entity_ids:
        lines.append(f"- Entities: {', '.join(code(e) for e in alert.entity_ids)}")
    return "\n".join(lines)


async def create_incident(
    session: AsyncSession,
    alert: Alert,
    route: Route,
    *,
    entity_ids: Sequence[str],
    keys: Sequence[str],
    via_label: str,
    now: datetime,
    tags: Sequence[str] = (),
    downgraded: Downgrade | None = None,
) -> str:
    """Insert the incident with the ticketing core's rules and emit ``ticket.created``.

    ``tags`` are system tags KNOTS sets at creation (``testing`` for canary items, in
    system scope only: the database refuses a system tag otherwise). A ``testing`` item
    gets no SLA clocks (``sla.applies``). ``downgraded``: a SOC suppression lowered the
    priority (``route`` already carries ``low``); the one ``ticket.created`` event names it
    (``suppressionId``, ``priorityBefore``), so the incident still gets exactly one entry
    for its creation (ADR 0025 S2).

    FT-030 (ADR 0025 S4, Q3): a severe incident is a later true positive, which suspends
    the suppressions that hid signals on its entities, in this transaction, before the
    incident commits."""
    workflow = workflow_for(INCIDENT)
    number = await session.scalar(select(ticket_number_seq.next_value()))
    ticket_id = f"{TICKET_PREFIX[INCIDENT]}-{number}"
    policy = await sla.policy_for(session, route.priority) if sla.applies(tags) else None
    session.add(
        Ticket(
            id=ticket_id,
            type=INCIDENT,
            title=alert.title,
            description_md=description(alert, via_label),
            state=workflow.initial_state,
            priority=route.priority,
            classification=route.classification,
            cid_fields=[],
            assignment_group_id=route.group_id,
            assignee_id=None,
            requester_id=None,
            created_by=SYSTEM_ACTOR_ID,
            parent_id=None,
            sla_policy_id=None if policy is None else policy[0],
            discovered_at=min(alert.occurred_at, now),
            created_at=now,
            source=alert.via,
        )
    )
    await session.flush()
    for tag in dict.fromkeys(tags):
        session.add(TicketTag(ticket_id=ticket_id, tag_id=tag, added_by=None))
    if policy is not None:
        for clock in sla.plan(now, policy[1]):
            session.add(TicketSlaClock(ticket_id=ticket_id, name=clock.name, due_at=clock.due_at))
    payload: dict[str, JsonValue] = {
        "ticketId": ticket_id,
        "type": INCIDENT.value,
        "state": workflow.initial_state,
        "priority": route.priority.value,
        "classification": route.classification.value,
        "assignmentGroupId": route.group_id,
        "assigneeId": None,
        "parentId": None,
        "slaPolicyId": None if policy is None else policy[0],
        **_alert_fields(alert, entity_ids, keys, via_label),
        "verb": "created this ticket from alert",
        "routingRule": route.rule_index,
    }
    if downgraded is not None:
        payload["suppressionId"] = downgraded.suppression_id
        payload["priorityBefore"] = downgraded.priority_before.value
        payload["verb"] = (
            f"created this ticket at {route.priority.value} priority (lowered from "
            f"{downgraded.priority_before.value} by {downgraded.suppression_id}) from alert"
        )
    if tags:
        payload["tags"] = list(dict.fromkeys(tags))
    _emit_ticket(session, TICKET_CREATED, ticket_id, payload)
    await session.flush()
    if route.priority in SEVERE_PRIORITIES or alert.severity.value in SEVERE_ALERTS:
        from vibesoar_worker.suppressions.review import review_on_true_positive

        await review_on_true_positive(
            session,
            entity_refs=list(dict.fromkeys([*entity_ids, *alert.entity_ids])),
            trigger_ref=f"ticket:{ticket_id}",
            ticket_id=ticket_id,
            now=now,
            testing=TESTING_TAG in tags,
        )
    return ticket_id


async def attach_alert(
    session: AsyncSession,
    ticket_id: str,
    alert: Alert,
    *,
    entity_ids: Sequence[str],
    keys: Sequence[str],
    shared: Sequence[str],
    via_label: str,
    now: datetime,
    would_suppress: str | None = None,
) -> None:
    """Record the alert on the ticket: one ``detection.alert_attached`` event.

    ``would_suppress``: a SOC suppression matched, but the case is open, so the alert
    joins it (SG4); the event names the suppression instead of a second event. A severe
    alert is a later true positive (FT-030, Q3) and suspends the suppressions on its
    entities."""
    row = await session.scalar(select(Ticket).where(Ticket.id == ticket_id).with_for_update())
    if row is not None:
        row.updated_at = now
    payload: dict[str, JsonValue] = {
        "ticketId": ticket_id,
        **_alert_fields(alert, entity_ids, keys, via_label),
        "verb": "attached alert",
        "correlatedOn": list(shared),
    }
    if would_suppress is not None:
        payload["suppressionId"] = would_suppress
        payload["verb"] = (
            f"attached alert (it would have been suppressed by {would_suppress}; "
            "joined because the case is open)"
        )
    _emit_ticket(session, ALERT_ATTACHED, ticket_id, payload)
    await session.flush()
    if alert.severity.value in SEVERE_ALERTS:
        from vibesoar_worker.suppressions.review import review_on_true_positive

        testing = await session.scalar(
            select(func.count())
            .select_from(TicketTag)
            .where(TicketTag.ticket_id == ticket_id, TicketTag.tag_id == TESTING_TAG)
        )
        await review_on_true_positive(
            session,
            entity_refs=list(dict.fromkeys([*entity_ids, *alert.entity_ids])),
            trigger_ref=f"ticket:{ticket_id}",
            ticket_id=ticket_id,
            now=now,
            testing=bool(testing),
        )


def _emit_ticket(
    session: AsyncSession, event_type: str, ticket_id: str, payload: dict[str, JsonValue]
) -> None:
    session.add(
        OutboxEvent(
            event_type=event_type,
            aggregate_type="ticket",
            aggregate_id=ticket_id,
            actor_id=SYSTEM_ACTOR_ID,
            payload=payload,
        )
    )


SIGNAL_NAMESPACE = uuid.UUID("6f1d3c52-8a47-4e0b-9c2d-1b5e7a9f3d64")
"""Signal ids (KN-013) are UUIDv5 of the source and the transport item, so reading the same
item again finds the same row (a re-read, not a duplicate)."""


def signal_id(source_id: str, item_id: str) -> uuid.UUID:
    return uuid.uuid5(SIGNAL_NAMESPACE, f"{source_id}\n{item_id}")


def alert_source(alert: Alert) -> str:
    """The source of an alert: its connector (also for the built-in rule runner)."""
    return alert.via


async def record_alert_signal(
    session: AsyncSession,
    alert: Alert,
    ticket_id: str | None,
    classification: Classification,
    now: datetime,
    *,
    suppression_id: str | None = None,
) -> None:
    """Every alert detection turns into or attaches to a work item is a signal too
    (``correlated``), so the source statistics count the VS-020 path as well. An alert a
    SOC suppression hid (``ticket_id`` ``None``) is stored ``suppressed`` with its
    ``suppression_id``, and counted in the same statistics (ADR 0025 S4)."""
    source = alert_source(alert)
    external = alert.external_id if alert.provider != BUILTIN else f"builtin:{alert.external_id}"
    await session.execute(
        insert(Signal)
        .values(
            id=signal_id(source, f"alert:{external}"),
            source_id=source,
            external_id=external[:200],
            kind=SignalKind.ALERT,
            severity=SignalSeverity(alert.severity.value),
            title=plain_text(alert.title) or "Alert",
            observed_at=alert.occurred_at,
            received_at=now,
            entity_refs=list(alert.entity_ids),
            ticket_id=ticket_id,
            disposition=SignalDisposition.CORRELATED
            if ticket_id is not None
            else SignalDisposition.SUPPRESSED,
            classification=classification,
            suppression_id=suppression_id,
        )
        .on_conflict_do_nothing()
    )


def alert_signal_id(alert: Alert) -> uuid.UUID:
    """The id of an alert's signal (``record_alert_signal``)."""
    external = alert.external_id if alert.provider != BUILTIN else f"builtin:{alert.external_id}"
    return signal_id(alert_source(alert), f"alert:{external}")


async def suppressed_alert(session: AsyncSession, alert: Alert) -> str | None:
    """The suppression that hid this alert before, if it did: the poll reads its 2 h
    lookback again on every round, so a hidden alert is a duplicate, not a second match."""
    found = await session.scalar(
        select(Signal.suppression_id).where(
            Signal.id == alert_signal_id(alert),
            Signal.disposition == SignalDisposition.SUPPRESSED,
        )
    )
    return None if found is None else str(found)


async def canonical_refs(session: AsyncSession, refs: Sequence[str]) -> list[str]:
    """Each ref resolved through ``entity_aliases`` if known (read only): what matching and
    correlation compare, without creating an entity node."""
    if not refs:
        return []
    rows = await session.execute(
        select(EntityAlias.alias, EntityAlias.entity_id).where(EntityAlias.alias.in_(refs))
    )
    aliases = {str(alias): str(entity) for alias, entity in rows}
    return list(dict.fromkeys(aliases.get(ref, ref) for ref in refs))
