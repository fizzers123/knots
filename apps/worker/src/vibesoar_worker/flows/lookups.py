"""Read-only lookups a flow may make through the SDK: the synced inventory and the entity
graph, **scoped to the run** (KN-014 review H2).

- A run may look up only the entities its batch names (every ``<kind>:<key>`` string in
  the items) and, at most one hop further, entities that a ``neighbours`` call on one of
  those returned. A service is answered only after a ``hosts`` lookup returned it.
- Nothing above the run's classification cap is returned: ``internal`` for TEST, the
  flow's declared ``maxClassification`` for PROD. An entity counts at its
  ``classification`` attribute (``internal`` without one), a host at the higher of its
  own and its service's data classification.
- TEST runs never read the database: they get :func:`static_lookups` over a synthetic
  inventory (``pipeline.SYNTHETIC_INVENTORY``).
- Decision flows (SIMPLE S2) also get ``rulebase`` (the rules of a firewall
  ``device:<name>`` the batch names: their normalised policy and provenance, at most
  :data:`MAX_RULES`) and ``entitlements`` (the groups and applications a ``user:<id>``
  of the batch is a member of, at most :data:`MAX_EDGES`; each becomes a one-hop
  neighbour). Both follow the same scope and cap rules.

An ``entity`` answer is the node's id, kind and display name and, when it has any, its
``cti.<instance>`` attributes (AN-032: whether a CTI indicator naming it is active), never
another attribute.

Every answer is built here; the kernel never sees a connection, a query or a credential.
"""

import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Final

from knots.protocol import Lookup
from pydantic import JsonValue
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import Classification, EdgeKind, EntityKind
from vibesoar_db import models as db
from vibesoar_db.rls import apply_system_scope
from vibesoar_policy.classification import rank
from vibesoar_worker.inventory import store as inventory_store

type JsonObject = dict[str, JsonValue]
LookupHandler = Callable[[Lookup, JsonObject], Awaitable[JsonValue]]

MAX_IDS: Final = 200
MAX_EDGES: Final = 200
MAX_SCOPE: Final = 20_000
MAX_RULES: Final = 500
CTI_ATTRIBUTE_PREFIX: Final = "cti."
RULE_RECORD_SEPARATOR: Final = "~"
"""Firewall change records are entities ``<rule id>~<ticket>``; they are not rules."""
_ENTITY = re.compile(r"^[a-z_]+:[^\s/]{1,250}$")
_SERVICE = re.compile(r"^AA-[0-9]{4}$")


def _classification(value: object) -> Classification:
    try:
        return Classification(str(value)) if value is not None else Classification.INTERNAL
    except ValueError:
        return Classification.CID


@dataclass
class LookupScope:
    """What one run may look up."""

    entity_ids: set[str]
    cap: Classification
    neighbours: set[str] = field(default_factory=set)
    services: set[str] = field(default_factory=set)

    def allows(self, entity_id: str) -> bool:
        return entity_id in self.entity_ids or entity_id in self.neighbours

    def within(self, classification: Classification) -> bool:
        return rank(classification) <= rank(self.cap)


def _collect(value: JsonValue, found: set[str], depth: int = 0) -> None:
    if depth > 24 or len(found) >= MAX_SCOPE:
        return
    if isinstance(value, str):
        if _ENTITY.match(value):
            found.add(value)
    elif isinstance(value, dict):
        for child in value.values():
            _collect(child, found, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _collect(child, found, depth + 1)


def scope_for(batch: list[JsonObject], cap: Classification) -> LookupScope:
    """The entity ids the batch names (``<kind>:<key>`` strings anywhere in its items)."""
    found: set[str] = set()
    for item in batch:
        _collect(item, found)
    return LookupScope(entity_ids=found, cap=cap)


LookupSource = Callable[[LookupScope], LookupHandler]
"""Builds the handler for one run's scope."""


def _ids(args: JsonObject, key: str, scope: LookupScope) -> list[str]:
    raw = args.get(key)
    if not isinstance(raw, list):
        return []
    return [v for v in raw if isinstance(v, str) and _ENTITY.match(v) and scope.allows(v)][:MAX_IDS]


def _one(args: JsonObject, key: str) -> str | None:
    value = args.get(key)
    return value if isinstance(value, str) and _ENTITY.match(value) else None


def database_lookups(sessions: async_sessionmaker[AsyncSession]) -> LookupSource:
    """PROD lookups in the synced inventory and the entity graph, in system scope.

    Edges go at most one hop: only from an entity the batch itself names.
    """

    def for_scope(scope: LookupScope) -> LookupHandler:
        async def lookup(what: Lookup, args: JsonObject) -> JsonValue:
            async with sessions() as session, session.begin():
                await apply_system_scope(session)
                if what is Lookup.HOSTS:
                    return await _hosts(session, scope, _ids(args, "deviceIds", scope))
                if what is Lookup.SERVICE:
                    return await _service(session, scope, args.get("serviceId"))
                if what is Lookup.RULEBASE:
                    firewall = _one(args, "firewallId")
                    if firewall is None or firewall not in scope.entity_ids:
                        return []
                    return await _rulebase(session, scope, firewall)
                if what is Lookup.ENTITLEMENTS:
                    user = _one(args, "userId")
                    if user is None or not user.startswith("user:"):
                        return []
                    if user not in scope.entity_ids:
                        return []
                    return await _entitlements(session, scope, user)
                entity_id = _one(args, "entityId")
                if entity_id is None or not scope.allows(entity_id):
                    return None if what is Lookup.ENTITY else []
                if what is Lookup.ENTITY:
                    return await _entity(session, scope, entity_id)
                if entity_id not in scope.entity_ids:
                    return []
                return await _edges(session, scope, entity_id)

        return lookup

    return for_scope


async def _levels(session: AsyncSession, ids: list[str]) -> dict[str, Classification]:
    if not ids:
        return {}
    rows = await session.execute(
        select(db.Entity.id, db.Entity.attributes).where(db.Entity.id.in_(ids))
    )
    return {i: _classification(a.get("classification")) for i, a in rows}


async def _hosts(session: AsyncSession, scope: LookupScope, devices: list[str]) -> JsonValue:
    hosts = await inventory_store.host_services(
        session, [d for d in devices if d.startswith("device:")]
    )
    services = {h.service_id for h in hosts}
    data = (
        dict(
            (
                await session.execute(
                    select(db.Service.id, db.Service.data_classification).where(
                        db.Service.id.in_(services)
                    )
                )
            ).all()
        )
        if services
        else {}
    )
    levels = await _levels(session, [h.host_id for h in hosts])
    answer: list[JsonValue] = []
    for h in hosts:
        level = max(
            levels.get(h.host_id, Classification.INTERNAL),
            data.get(h.service_id, Classification.CID),
            key=rank,
        )
        if not scope.within(level):
            continue
        scope.services.add(h.service_id)
        answer.append(
            {
                "hostId": h.host_id,
                "serviceId": h.service_id,
                "serviceName": h.service_name,
                "environment": h.environment.value,
                "criticality": h.criticality.value,
            }
        )
    return answer


async def _service(session: AsyncSession, scope: LookupScope, service_id: object) -> JsonValue:
    if not isinstance(service_id, str) or not _SERVICE.match(service_id):
        return None
    if service_id not in scope.services:
        return None
    service = await session.get(db.Service, service_id)
    if service is None or not scope.within(service.data_classification):
        return None
    return {"id": service.id, "name": service.name, "criticality": service.criticality.value}


def cti_attributes(attributes: Mapping[str, object]) -> JsonObject:
    """An entity's ``cti.<instance>`` attributes (AN-032), the only attributes a lookup
    returns: what the Decide rule ``vs-cti-0001`` reads, nothing else of the node."""
    return {
        k: v
        for k, v in attributes.items()
        if k.startswith(CTI_ATTRIBUTE_PREFIX) and isinstance(v, dict)
    }


async def _entity(session: AsyncSession, scope: LookupScope, entity_id: str) -> JsonValue:
    entity = await session.get(db.Entity, entity_id)
    if entity is None or not scope.within(_classification(entity.attributes.get("classification"))):
        return None
    found: JsonObject = {
        "id": entity.id,
        "kind": entity.kind.value,
        "displayName": entity.display_name,
    }
    cti = cti_attributes(entity.attributes)
    if cti:
        found["attributes"] = cti
    return found


async def _edges(session: AsyncSession, scope: LookupScope, entity_id: str) -> JsonValue:
    rows = list(
        await session.execute(
            select(db.Edge.from_id, db.Edge.to_id, db.Edge.kind)
            .where(or_(db.Edge.from_id == entity_id, db.Edge.to_id == entity_id))
            .order_by(db.Edge.id)
            .limit(MAX_EDGES)
        )
    )
    others = sorted({t if f == entity_id else f for f, t, _ in rows})
    levels = await _levels(session, others)
    answer: list[JsonValue] = []
    for f, t, kind in rows:
        other = t if f == entity_id else f
        if not scope.within(levels.get(other, Classification.INTERNAL)):
            continue
        scope.neighbours.add(other)
        answer.append({"from": f, "to": t, "kind": kind.value})
    return answer


async def _rulebase(session: AsyncSession, scope: LookupScope, firewall: str) -> JsonValue:
    if not firewall.startswith("device:"):
        return []
    prefix = "firewall_rule:" + firewall.removeprefix("device:") + "-"
    rows = list(
        await session.execute(
            select(db.Entity, db.Provenance)
            .outerjoin(db.Provenance, db.Provenance.object_id == db.Entity.id)
            .where(
                db.Entity.kind == EntityKind.FIREWALL_RULE,
                db.Entity.id.startswith(prefix, autoescape=True),
                db.Entity.id.not_like(f"%{RULE_RECORD_SEPARATOR}%"),
            )
            .order_by(db.Entity.id)
            .limit(MAX_RULES)
        )
    )
    answer: list[JsonValue] = []
    for entity, provenance in rows:
        if not scope.within(_classification(entity.attributes.get("classification"))):
            continue
        policy = entity.attributes.get("policy")
        review = provenance.next_review_at if provenance is not None else None
        answer.append(
            {
                "id": entity.id,
                "displayName": entity.display_name,
                "policy": _json(policy),
                "requestTicketId": provenance.request_ticket_id if provenance else None,
                "businessOwnerId": provenance.business_owner_id if provenance else None,
                "nextReviewAt": review.isoformat() if review is not None else None,
            }
        )
    return answer


def _json(value: object) -> JsonValue:
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, list):
        return [_json(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _json(v) for k, v in value.items()}
    return None


async def _entitlements(session: AsyncSession, scope: LookupScope, user: str) -> JsonValue:
    rows = list(
        await session.execute(
            select(db.Entity.id, db.Entity.kind, db.Entity.display_name, db.Entity.attributes)
            .join(db.Edge, db.Edge.to_id == db.Entity.id)
            .where(
                db.Edge.from_id == user,
                db.Edge.kind == EdgeKind.MEMBER_OF,
                db.Entity.kind.in_([EntityKind.GROUP, EntityKind.APPLICATION]),
            )
            .order_by(db.Entity.id)
            .limit(MAX_EDGES)
        )
    )
    answer: list[JsonValue] = []
    for entity_id, kind, name, attributes in rows:
        if not scope.within(_classification(attributes.get("classification"))):
            continue
        scope.neighbours.add(entity_id)
        answer.append({"id": entity_id, "kind": kind.value, "displayName": name})
    return answer


@dataclass(frozen=True)
class StaticInventory:
    """A synthetic inventory and graph for TEST runs."""

    hosts: Mapping[str, JsonObject] = field(default_factory=dict)
    services: Mapping[str, JsonObject] = field(default_factory=dict)
    entities: Mapping[str, JsonObject] = field(default_factory=dict)
    edges: Mapping[str, list[JsonObject]] = field(default_factory=dict)
    rulebase: Mapping[str, list[JsonObject]] = field(default_factory=dict)
    entitlements: Mapping[str, list[JsonObject]] = field(default_factory=dict)


def static_lookups(data: StaticInventory) -> LookupSource:
    """Lookups over synthetic data, with the same scope rules as PROD."""

    def for_scope(scope: LookupScope) -> LookupHandler:
        async def lookup(what: Lookup, args: JsonObject) -> JsonValue:
            if what is Lookup.HOSTS:
                found: list[JsonValue] = []
                for device in _ids(args, "deviceIds", scope):
                    host = data.hosts.get(device)
                    if host is not None:
                        scope.services.add(str(host.get("serviceId")))
                        found.append(dict(host))
                return found
            if what is Lookup.SERVICE:
                key = args.get("serviceId")
                if not isinstance(key, str) or key not in scope.services:
                    return None
                service = data.services.get(key)
                return dict(service) if service is not None else None
            if what in (Lookup.RULEBASE, Lookup.ENTITLEMENTS):
                key = _one(args, "firewallId" if what is Lookup.RULEBASE else "userId")
                if key is None or key not in scope.entity_ids:
                    return []
                table = data.rulebase if what is Lookup.RULEBASE else data.entitlements
                found_items: list[JsonValue] = []
                for entry in table.get(key, [])[:MAX_RULES]:
                    if what is Lookup.ENTITLEMENTS:
                        scope.neighbours.add(str(entry.get("id")))
                    found_items.append(dict(entry))
                return found_items
            entity_id = _one(args, "entityId")
            if entity_id is None or not scope.allows(entity_id):
                return None if what is Lookup.ENTITY else []
            if what is Lookup.ENTITY:
                entity = data.entities.get(entity_id)
                if entity is None:
                    return None
                answer: JsonObject = {k: v for k, v in entity.items() if k != "attributes"}
                attributes = entity.get("attributes")
                cti = cti_attributes(attributes) if isinstance(attributes, dict) else {}
                if cti:
                    answer["attributes"] = cti
                return answer
            if entity_id not in scope.entity_ids:
                return []
            edges: list[JsonValue] = []
            for edge in data.edges.get(entity_id, []):
                other = str(edge.get("to") if edge.get("from") == entity_id else edge.get("from"))
                scope.neighbours.add(other)
                edges.append(dict(edge))
            return edges

        return lookup

    return for_scope


def no_lookups() -> LookupSource:
    """For flows that need none (the source flows): every lookup answers nothing."""

    def for_scope(_scope: LookupScope) -> LookupHandler:
        async def lookup(what: Lookup, _args: JsonObject) -> JsonValue:
            lists = (Lookup.HOSTS, Lookup.NEIGHBOURS, Lookup.RULEBASE, Lookup.ENTITLEMENTS)
            return [] if what in lists else None

        return lookup

    return for_scope
