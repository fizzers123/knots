"""Database side of the inventory: write a CMDB snapshot, and link a ticket to its services.

The worker does not depend on the API package, so this mirrors the entity graph's merge
rules (``vibesoar_api.entities.upsert_entity``) for what the CMDB knows: ids and aliases
are lower case ``<kind>:<value>``, a known alias resolves to its node, the connector is
added to ``sources`` once, a classification is never lowered, and every changed entity
or edge emits one outbox event without attribute values. For inventory attributes
(``serviceInstanceId`` and ``cmdb``) the CMDB wins (ADR 0013).

The whole snapshot is written in one transaction under an advisory lock, so two syncs
never interleave and a failed sync changes nothing.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import and_, delete, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import EdgeKind, EntityKind, TicketType
from vibesoar_contracts.inventory import (
    HOST_SERVICE_INSTANCE_ATTRIBUTE,
    Environment,
    ServiceCriticality,
)
from vibesoar_db import models as db
from vibesoar_policy.sla import strictest
from vibesoar_worker.inventory.models import (
    CONNECTOR_ID,
    HostRecord,
    InstanceRecord,
    ServiceRecord,
    Snapshot,
)

log = structlog.get_logger("vibesoar.inventory")

LOCK_KEY = "vibesoar.inventory.sync"
SYNCED_EVENT = "inventory.synced"
LINKED_EVENT = "ticket.services_linked"
CMDB_ATTRIBUTE = "cmdb"
"""Entity attribute with the CMDB's view of a host (fqdn, address, OS, site, class)."""
DEFAULT_CLASSIFICATION = "internal"
"""Inventory metadata is internal; a service's ``dataClassification`` describes its data."""
_CLASSIFICATION_RANK = {"internal": 1, "confidential": 2, "cid": 3}


@dataclass
class SyncChanges:
    owners_added: int = 0
    services_created: int = 0
    services_updated: int = 0
    instances_created: int = 0
    instances_updated: int = 0
    entities_created: int = 0
    entities_updated: int = 0
    edges_created: int = 0
    edges_removed: int = 0
    hosts_unlinked: int = 0

    @property
    def changed(self) -> bool:
        return any(value > 0 for value in vars(self).values())

    def payload(self) -> dict[str, JsonValue]:
        return {_camel(key): value for key, value in vars(self).items()}


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(part.title() for part in rest)


async def lock(session: AsyncSession) -> None:
    await session.execute(text("SELECT pg_advisory_xact_lock(hashtext(:key))"), {"key": LOCK_KEY})


def _event(
    session: AsyncSession, event_type: str, aggregate_id: str, payload: dict[str, JsonValue]
) -> None:
    session.add(
        db.OutboxEvent(
            event_type=event_type,
            aggregate_type="entity",
            aggregate_id=aggregate_id,
            actor_id=None,
            payload=payload,
        )
    )


def add_synced_event(
    session: AsyncSession, changes: SyncChanges, *, rejected: int, counts: dict[str, int]
) -> None:
    """One audit record per sync that changed something. Counts only, no record content."""
    session.add(
        db.OutboxEvent(
            event_type=SYNCED_EVENT,
            aggregate_type="inventory",
            aggregate_id=CONNECTOR_ID,
            actor_id=None,
            payload={
                "connectorId": CONNECTOR_ID,
                "rejected": rejected,
                **{key: value for key, value in counts.items()},
                **changes.payload(),
            },
        )
    )


async def _resolve(session: AsyncSession, keys: Sequence[str]) -> str | None:
    """The canonical entity for the first known key (alias or entity id)."""
    lowered = [key.lower() for key in keys]
    result = await session.execute(
        select(db.EntityAlias.alias, db.EntityAlias.entity_id).where(
            db.EntityAlias.alias.in_(lowered)
        )
    )
    rows: dict[str, str] = {alias: entity_id for alias, entity_id in result}
    for key in lowered:
        if key in rows:
            return rows[key]
    found = await session.scalar(select(db.Entity.id).where(db.Entity.id.in_(lowered)).limit(1))
    return found


def _rank(value: object) -> int:
    return _CLASSIFICATION_RANK.get(value, 0) if isinstance(value, str) else 0


async def upsert_entity(
    session: AsyncSession,
    changes: SyncChanges,
    *,
    entity_id: str,
    kind: EntityKind,
    display_name: str,
    attributes: dict[str, JsonValue],
    now: datetime,
    aliases: Iterable[str] = (),
    rename: bool = True,
) -> str:
    """Create or merge one entity. Returns its canonical id.

    ``rename``: the CMDB's display name wins (services, instances). Hosts keep the name
    another product already gave them.
    """
    keys = list(dict.fromkeys([entity_id.lower(), *(a.lower() for a in aliases)]))
    target = await _resolve(session, keys) or keys[0]
    row = await session.scalar(
        select(db.Entity)
        .where(db.Entity.id == target)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    created = row is None
    changed = created
    if row is None:
        session.add(
            db.Entity(
                id=target,
                kind=kind,
                display_name=display_name,
                attributes={"classification": DEFAULT_CLASSIFICATION, **attributes},
                sources=[CONNECTOR_ID],
            )
        )
        await session.flush()
    else:
        merged: dict[str, object] = {**row.attributes, **attributes}
        old_class = row.attributes.get("classification")
        if old_class is None:
            merged["classification"] = DEFAULT_CLASSIFICATION
        elif _rank(attributes.get("classification")) < _rank(old_class):
            merged["classification"] = old_class
        sources = row.sources if CONNECTOR_ID in row.sources else [*row.sources, CONNECTOR_ID]
        name = display_name if rename else row.display_name
        if merged != row.attributes or sources != row.sources or name != row.display_name:
            row.attributes = merged
            row.sources = sources
            row.display_name = name
            row.updated_at = now
            changed = True
    added = await session.scalars(
        insert(db.EntityAlias)
        .values([{"alias": key, "entity_id": target, "source": CONNECTOR_ID} for key in keys])
        .on_conflict_do_nothing(index_elements=[db.EntityAlias.alias])
        .returning(db.EntityAlias.alias)
    )
    aliases_added = len(list(added))
    if changed or aliases_added:
        if created:
            changes.entities_created += 1
        else:
            changes.entities_updated += 1
        _event(
            session,
            "entity.upserted",
            target,
            {"source": CONNECTOR_ID, "created": created, "aliasesAdded": aliases_added},
        )
    return target


async def upsert_edge(
    session: AsyncSession, changes: SyncChanges, from_id: str, to_id: str, kind: EdgeKind
) -> None:
    inserted = await session.scalar(
        insert(db.Edge)
        .values(from_id=from_id, to_id=to_id, kind=kind, sources=[CONNECTOR_ID])
        .on_conflict_do_nothing(index_elements=[db.Edge.from_id, db.Edge.to_id, db.Edge.kind])
        .returning(db.Edge.id)
    )
    created = inserted is not None
    if not created:
        row = await session.scalar(
            select(db.Edge)
            .where(db.Edge.from_id == from_id, db.Edge.to_id == to_id, db.Edge.kind == kind)
            .with_for_update()
        )
        if row is None or CONNECTOR_ID in row.sources:
            return
        row.sources = [*row.sources, CONNECTOR_ID]
    changes.edges_created += int(created)
    _event(
        session,
        "entity.edge_upserted",
        from_id,
        {"to": to_id, "kind": kind.value, "source": CONNECTOR_ID, "created": created},
    )


async def remove_other_edges(
    session: AsyncSession,
    changes: SyncChanges,
    from_id: str,
    kind: EdgeKind,
    target_kind: EntityKind,
    keep: str | None,
) -> None:
    """Delete ``from_id -kind->`` edges to entities of ``target_kind`` other than ``keep``:
    the CMDB moved a host to another instance, or a service to another owner."""
    targets = select(db.Entity.id).where(db.Entity.kind == target_kind)
    condition = and_(db.Edge.from_id == from_id, db.Edge.kind == kind, db.Edge.to_id.in_(targets))
    if keep is not None:
        condition = and_(condition, db.Edge.to_id != keep)
    removed = list(await session.scalars(delete(db.Edge).where(condition).returning(db.Edge.to_id)))
    for to_id in removed:
        changes.edges_removed += 1
        _event(
            session,
            "entity.edge_removed",
            from_id,
            {"to": to_id, "kind": kind.value, "source": CONNECTOR_ID},
        )


async def _owners(session: AsyncSession, changes: SyncChanges, snapshot: Snapshot) -> None:
    """Service owners are people the bank's directory knows. One the KNOTS directory cache
    does not know yet is added without roles, so it can never log in or be assigned work."""
    owners = {s.owner_id: s.owner_name for s in snapshot.services.values()}
    if not owners:
        return
    added = await session.scalars(
        insert(db.User)
        .values(
            [{"id": login, "display_name": name, "roles": []} for login, name in owners.items()]
        )
        .on_conflict_do_nothing(index_elements=[db.User.id])
        .returning(db.User.id)
    )
    changes.owners_added += len(list(added))


async def _services(
    session: AsyncSession, changes: SyncChanges, services: Iterable[ServiceRecord], now: datetime
) -> None:
    for record in services:
        row = await session.get(db.Service, record.id, with_for_update=True)
        values = {
            "name": record.name,
            "description": record.description,
            "criticality": record.criticality,
            "data_classification": record.data_classification,
            "owner_id": record.owner_id,
            "business_unit": record.business_unit,
        }
        if row is None:
            session.add(db.Service(id=record.id, source=CONNECTOR_ID, synced_at=now, **values))
            changes.services_created += 1
            continue
        if any(getattr(row, key) != value for key, value in values.items()):
            for key, value in values.items():
                setattr(row, key, value)
            changes.services_updated += 1
        row.synced_at = now
    await session.flush()


async def _instances(
    session: AsyncSession,
    changes: SyncChanges,
    instances: Iterable[InstanceRecord],
    now: datetime,
) -> None:
    for record in instances:
        row = await session.get(db.ServiceInstance, record.id, with_for_update=True)
        values = {
            "service_id": record.service_id,
            "environment": record.environment,
            "name": record.name,
        }
        if row is None:
            session.add(db.ServiceInstance(id=record.id, synced_at=now, **values))
            changes.instances_created += 1
            continue
        if any(getattr(row, key) != value for key, value in values.items()):
            for key, value in values.items():
                setattr(row, key, value)
            changes.instances_updated += 1
        row.synced_at = now
    await session.flush()


def _host_attributes(host: HostRecord, instance: InstanceRecord) -> dict[str, JsonValue]:
    cmdb: dict[str, JsonValue] = {
        "serviceId": instance.service_id,
        "environment": instance.environment.value,
    }
    for key, value in (
        ("fqdn", host.fqdn),
        ("ipAddress", host.ip_address),
        ("os", host.os),
        ("location", host.location),
        ("company", host.company),
        ("class", host.host_class),
    ):
        if value is not None:
            cmdb[key] = value
    return {HOST_SERVICE_INSTANCE_ATTRIBUTE: instance.id, CMDB_ATTRIBUTE: cmdb}


async def _unlink_missing_hosts(
    session: AsyncSession, changes: SyncChanges, present: set[str], now: datetime
) -> None:
    """Hosts the CMDB no longer lists: they become "not in inventory"."""
    rows = list(
        await session.scalars(
            select(db.Entity)
            .where(
                db.Entity.kind == EntityKind.DEVICE,
                db.Entity.attributes.has_key(HOST_SERVICE_INSTANCE_ATTRIBUTE),
                db.Entity.sources.contains([CONNECTOR_ID]),
            )
            .with_for_update()
        )
    )
    for row in rows:
        if row.id in present:
            continue
        row.attributes = {
            k: v
            for k, v in row.attributes.items()
            if k not in (HOST_SERVICE_INSTANCE_ATTRIBUTE, CMDB_ATTRIBUTE)
        }
        row.updated_at = now
        changes.hosts_unlinked += 1
        _event(
            session,
            "entity.upserted",
            row.id,
            {"source": CONNECTOR_ID, "created": False, "aliasesAdded": 0},
        )
        await remove_other_edges(
            session, changes, row.id, EdgeKind.RUNS_ON, EntityKind.SERVICE_INSTANCE, None
        )


async def apply_snapshot(session: AsyncSession, snapshot: Snapshot, now: datetime) -> SyncChanges:
    """Write the snapshot: tables, entities and edges. Only flushes; the caller commits.

    Only a clean snapshot unlinks missing hosts: a host that failed validation is not
    "gone"."""
    changes = SyncChanges()
    await _owners(session, changes, snapshot)
    await _services(session, changes, snapshot.services.values(), now)
    await _instances(session, changes, snapshot.instances.values(), now)

    service_entities: dict[str, str] = {}
    for service in snapshot.services.values():
        entity = await upsert_entity(
            session,
            changes,
            now=now,
            entity_id=service.entity_id,
            kind=EntityKind.SERVICE,
            display_name=service.name,
            attributes={
                "serviceId": service.id,
                "criticality": service.criticality.value,
                "dataClassification": service.data_classification.value,
                "businessUnit": service.business_unit,
                "ownerId": service.owner_id,
            },
        )
        owner = await upsert_entity(
            session,
            changes,
            now=now,
            entity_id=f"user:{service.owner_id}",
            kind=EntityKind.USER,
            display_name=service.owner_name,
            attributes={},
            rename=False,
        )
        await upsert_edge(session, changes, entity, owner, EdgeKind.OWNED_BY)
        await remove_other_edges(
            session, changes, entity, EdgeKind.OWNED_BY, EntityKind.USER, owner
        )
        service_entities[service.id] = entity

    instance_entities: dict[str, str] = {}
    for instance in snapshot.instances.values():
        entity = await upsert_entity(
            session,
            changes,
            now=now,
            entity_id=instance.entity_id,
            kind=EntityKind.SERVICE_INSTANCE,
            display_name=instance.name,
            attributes={
                HOST_SERVICE_INSTANCE_ATTRIBUTE: instance.id,
                "serviceId": instance.service_id,
                "environment": instance.environment.value,
            },
        )
        target = service_entities[instance.service_id]
        await upsert_edge(session, changes, entity, target, EdgeKind.INSTANCE_OF)
        await remove_other_edges(
            session, changes, entity, EdgeKind.INSTANCE_OF, EntityKind.SERVICE, target
        )
        instance_entities[instance.id] = entity

    present: set[str] = set()
    for host in snapshot.hosts.values():
        instance = snapshot.instances[host.instance_id]
        aliases = [f"device:{host.fqdn}"] if host.fqdn else []
        entity = await upsert_entity(
            session,
            changes,
            now=now,
            entity_id=host.entity_id,
            kind=EntityKind.DEVICE,
            display_name=host.name,
            attributes=_host_attributes(host, instance),
            aliases=aliases,
            rename=False,
        )
        target = instance_entities[host.instance_id]
        await upsert_edge(session, changes, entity, target, EdgeKind.RUNS_ON)
        await remove_other_edges(
            session, changes, entity, EdgeKind.RUNS_ON, EntityKind.SERVICE_INSTANCE, target
        )
        present.add(entity)

    if snapshot.rejected == 0:
        await _unlink_missing_hosts(session, changes, present, now)
    await session.flush()
    return changes


@dataclass(frozen=True)
class HostService:
    host_id: str
    service_id: str
    service_name: str
    environment: Environment
    criticality: ServiceCriticality


@dataclass(frozen=True)
class LinkOutcome:
    added: list[HostService] = field(default_factory=list)
    due_at: datetime | None = None
    due_reason: str | None = None
    prioritisation_requested: bool = False
    """A vulnerability's ``vulnerability_priority`` decision was requested (SM-020)."""

    @property
    def changed(self) -> bool:
        return bool(self.added) or self.due_at is not None


async def host_services(session: AsyncSession, device_ids: Sequence[str]) -> list[HostService]:
    """Service context of the hosts the synced inventory knows, in the given order."""
    if not device_ids:
        return []
    instance_attr = db.Entity.attributes[HOST_SERVICE_INSTANCE_ATTRIBUTE].astext
    rows = await session.execute(
        select(
            db.Entity.id,
            db.Service.id,
            db.Service.name,
            db.ServiceInstance.environment,
            db.Service.criticality,
        )
        .join(db.ServiceInstance, db.ServiceInstance.id == instance_attr)
        .join(db.Service, db.Service.id == db.ServiceInstance.service_id)
        .where(db.Entity.id.in_(list(device_ids)), db.Entity.kind == EntityKind.DEVICE)
    )
    found = {
        host: HostService(host, sid, name, Environment(env), ServiceCriticality(crit))
        for host, sid, name, env, crit in rows
    }
    return [found[d] for d in device_ids if d in found]


def _describe(items: Sequence[HostService]) -> str:
    seen: dict[str, HostService] = {}
    for item in items:
        seen.setdefault(item.service_id, item)
    return ", ".join(
        f"{i.service_id} {i.service_name} ({i.environment.value}, {i.criticality.value})"
        for i in seen.values()
    )


async def link_ticket_services(
    session: AsyncSession, ticket_id: str, device_ids: Sequence[str]
) -> LinkOutcome:
    """Record the services of a ticket's affected hosts in ``ticket_services`` and, for a
    vulnerability without a due date, set it from the SLA of the strictest host (the KNOTS
    default). A vulnerability that gained hosts or its due date also gets a
    prioritisation request (SM-020, KNOTS Simple Vulnerability Prioritisation): the
    decision may raise its priority or shorten its due date later, never the reverse.

    Idempotent: a re-run with the same hosts changes nothing and writes no event. A change
    writes one ``ticket.services_linked`` outbox event (one activity note, one audit
    record) that names services, environments and criticality, nothing else.
    """
    ticket = await session.scalar(
        select(db.Ticket).where(db.Ticket.id == ticket_id).with_for_update()
    )
    if ticket is None:
        return LinkOutcome()
    hosts = await host_services(session, device_ids)
    if not hosts:
        return LinkOutcome()
    service_ids = list(dict.fromkeys(h.service_id for h in hosts))
    inserted = set(
        await session.scalars(
            insert(db.TicketService)
            .values([{"ticket_id": ticket_id, "service_id": sid} for sid in service_ids])
            .on_conflict_do_nothing()
            .returning(db.TicketService.service_id)
        )
    )
    added = [h for h in hosts if h.service_id in inserted]
    due_at: datetime | None = None
    reason: str | None = None
    if ticket.type is TicketType.VULNERABILITY and ticket.due_at is None:
        best = strictest((h.environment, h.criticality) for h in hosts)
        if best is not None:
            environment, criticality, days = best
            due_at = ticket.created_at + timedelta(days=days)
            reason = f"{environment.value} {criticality.value}: {days} days"
            await session.execute(
                update(db.Ticket).where(db.Ticket.id == ticket_id).values(due_at=due_at)
            )
    requested = False
    if ticket.type is TicketType.VULNERABILITY and (added or due_at is not None):
        requested = await _request_priority(session, ticket, hosts)
    outcome = LinkOutcome(added, due_at, reason, requested)
    if outcome.changed:
        _linked_event(session, ticket_id, outcome)
    await session.flush()
    return outcome


async def _request_priority(
    session: AsyncSession, ticket: db.Ticket, hosts: Sequence[HostService]
) -> bool:
    """SM-020: ask KNOTS Simple Vulnerability Prioritisation for the priority and SLA of a
    newly linked vulnerability (``vibesoar_worker.vulnerability_priority``). The due date
    set above stays the KNOTS default's until the decision is applied. A context KNOTS
    cannot send requests nothing (logged by class only); the link is never failed by it."""
    from vibesoar_worker.flows.decisions import DecisionRequestError
    from vibesoar_worker.vulnerability_priority.request import request_priority

    try:
        await request_priority(session, ticket, hosts, now=datetime.now(UTC))
    except DecisionRequestError as error:
        log.warning(
            "inventory.priority_not_requested", ticket_id=ticket.id, error=type(error).__name__
        )
        return False
    return True


def _linked_event(session: AsyncSession, ticket_id: str, outcome: LinkOutcome) -> None:
    parts: list[str] = []
    if outcome.added:
        parts.append(_describe(outcome.added))
    if outcome.due_at is not None:
        parts.append(f"due {outcome.due_at.date().isoformat()} ({outcome.due_reason})")
    verb = (
        "linked the affected services"
        if outcome.due_at is None
        else "set the due date from the affected services"
        if not outcome.added
        else "linked the affected services and set the due date"
    )
    payload: dict[str, JsonValue] = {
        "verb": verb,
        "object": "; ".join(parts)[:500],
        "via": CONNECTOR_ID,
        "viaLabel": "ServiceNow CMDB",
        "serviceIds": list(dict.fromkeys(h.service_id for h in outcome.added)),
    }
    if outcome.due_at is not None:
        payload["dueAt"] = outcome.due_at.isoformat()
    session.add(
        db.OutboxEvent(
            event_type=LINKED_EVENT,
            aggregate_type="ticket",
            aggregate_id=ticket_id,
            actor_id=None,
            payload=payload,
        )
    )
