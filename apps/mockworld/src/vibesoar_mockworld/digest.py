"""The digest of a test tenant (CN-022, ``GET /_world/tenants/{id}/digest``).

One hash per **object** of every product of the tenant, by object id, never a value. The
connector checks of a version in TEST compare two digests: a read or a native dry run must
leave every hash as it was (purity, CG7, K6), an action may change only objects of its
targets (target confinement, CG12), the same idempotency key twice must act once.

**Objects** come from each mock's ``snapshot()`` (its mutable state and its event ids):

- a mapping collection (``isolated``, ``enabled``, ``policies``, ...): one object per key,
  ``<collection>/<key>``; a key whose value is a list of names (a group's members) gives
  one object per member instead, ``<collection>/<key>/<member>`` (an empty list none), so
  adding a member is a new object of that member and the group, not a change of the group;
- a list collection: one object per element, by the element's ``id`` when it has one
  (``machineActions/ma-0001-…``), by the element itself when it is a name (``members/
  jmeier>gg-…>Member``), else by its position;
- the product's events: ``events/<event id>``.

An object's hash is the SHA-256 of its state as canonical JSON. A key outside the object
id alphabet, or a long one, is replaced by ``#`` and 16 hex digits of its SHA-256.

**Entity ids** say which entities an object belongs to, for target confinement. They are
taken from the object's key and member, from strings of its state that are exactly an
entity id (``device:laptop-zh-0412``), exactly the key of an entity the tenant knows (its
inventories and events: ``jmeier`` is ``user:jmeier``), the first label of such a host
name (``laptop-zh-0412.corp.example``), an IP address, a SHA-256 or a host name; and, one
level deep, from the object a string names in another collection of the same product (a
firewall group's member names an address object, whose FQDN is the target). Free text with
spaces never yields an entity. An event belongs to its own entity ids.

**The lakehouse** (LY-030) is one more product, ``databricks-lakehouse`` (role
``connector``), from ``DatabricksModel.digest_objects()``: one object per landed file
(``files/<catalog>:<path>``, its content hash, size, load state and row count), one per
row of ``bronze.events`` and per copy (``bronze_events/<catalog>:<id>/<copy>``, so a row
shipped twice is two objects) with the row's own entity ids, and one per row of the Silver
tables. The hunting views never change and are left out; access tokens and statement
results are not objects, so a read leaves the digest as it was.

Limits: at most ``MAX_DIGEST_OBJECTS`` objects per product (then ``truncated``, and a
check that reads a cut digest fails), ``MAX_OBJECT_ENTITIES`` entity ids per object, and
strings are read to a depth of 8.
"""

import contextlib
import hashlib
import ipaddress
import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final

from vibesoar_connector_sdk import ConnectorError
from vibesoar_connectors_mock import MockConnector
from vibesoar_connectors_mock.databricks import DatabricksModel
from vibesoar_connectors_mock.remote.admin import (
    ENTITY_ID_PATTERN,
    MAX_DIGEST_OBJECTS,
    MAX_OBJECT_ENTITIES,
    OBJECT_ID_PATTERN,
    DigestRole,
    ObjectDigest,
    ProductDigest,
    TenantDigest,
)
from vibesoar_connectors_mock.remote.wire import LAKEHOUSE_PRODUCT
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import EntityKind
from vibesoar_mockworld.world import World

EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
MAX_DEPTH: Final = 8
MAX_STRINGS: Final = 200
_OBJECT_ID: Final = re.compile(OBJECT_ID_PATTERN)
_ENTITY_ID: Final = re.compile(ENTITY_ID_PATTERN)
_PART: Final = re.compile(r"^[A-Za-z0-9_.:@>#+=-]{1,128}$")
_HOST: Final = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_SHA256: Final = re.compile(r"^[0-9a-f]{64}$")
_KINDS: Final = frozenset(kind.value for kind in EntityKind)


@dataclass
class _Raw:
    object_id: str
    state: JsonValue
    names: set[str] = field(default_factory=set)
    entity_ids: set[str] = field(default_factory=set)


def _part(text: str) -> str:
    if _PART.fullmatch(text):
        return text
    return "#" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _object_id(*parts: str) -> str:
    candidate = "/".join(_part(p) for p in parts)
    if _OBJECT_ID.fullmatch(candidate):
        return candidate
    return "/".join([_part(parts[0])[:64], *("#" + _hash(p)[:16] for p in parts[1:])])


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical(value: JsonValue) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _strings(value: JsonValue, depth: int = 0) -> Iterator[str]:
    """Every string (and mapping key) of ``value``, to ``MAX_DEPTH``."""
    if depth > MAX_DEPTH:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, int | float) and not isinstance(value, bool):
        yield str(value)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item, depth + 1)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item, depth + 1)


def _names(text: str) -> set[str]:
    """What one string may name: itself, the parts of ``a>b>c``, an address of a CIDR."""
    lowered = text.strip().lower()
    if not lowered or " " in lowered or len(lowered) > 250:
        return set()
    found = {lowered}
    if ">" in lowered:
        found.update(p for p in lowered.split(">") if p)
    if "/" in lowered:
        head = lowered.split("/", 1)[0]
        if head:
            found.add(head)
    return found


def _bounded_names(state: JsonValue) -> set[str]:
    found: set[str] = set()
    for count, text in enumerate(_strings(state)):
        if count >= MAX_STRINGS:
            break
        found |= _names(text)
    return found


def _raw_objects(snapshot: Mapping[str, JsonValue]) -> list[_Raw]:
    state = snapshot.get("state")
    objects: list[_Raw] = []
    for collection, value in sorted(state.items()) if isinstance(state, dict) else []:
        if isinstance(value, dict):
            for key, item in sorted(value.items()):
                if isinstance(item, list) and all(isinstance(m, str) for m in item):
                    for member in sorted({m for m in item if isinstance(m, str)}):
                        objects.append(
                            _Raw(
                                _object_id(collection, key, member),
                                member,
                                _names(key) | _names(member),
                            )
                        )
                    continue
                objects.append(
                    _Raw(_object_id(collection, key), item, _names(key) | _bounded_names(item))
                )
        elif isinstance(value, list):
            for index, item in enumerate(value):
                if isinstance(item, dict) and isinstance(item.get("id"), str | int):
                    name = str(item["id"])
                    objects.append(_Raw(_object_id(collection, name), item, _bounded_names(item)))
                elif isinstance(item, str | int) and not isinstance(item, bool):
                    objects.append(_Raw(_object_id(collection, str(item)), item, _names(str(item))))
                else:
                    objects.append(
                        _Raw(_object_id(collection, f"#{index}"), item, _bounded_names(item))
                    )
        else:
            objects.append(_Raw(_object_id(collection), value))
    return objects


@dataclass
class _Known:
    """The entities the tenant knows: their ids, and their keys to ids."""

    ids: set[str] = field(default_factory=set)
    by_key: dict[str, set[str]] = field(default_factory=dict)

    def add(self, entity_id: str) -> None:
        lowered = entity_id.lower()
        if not _ENTITY_ID.fullmatch(lowered):
            return
        self.ids.add(lowered)
        key = lowered.split(":", 1)[1]
        self.by_key.setdefault(key, set()).add(lowered)
        if "." in key:
            self.by_key.setdefault(key.split(".", 1)[0], set()).add(lowered)

    def resolve(self, names: set[str]) -> set[str]:
        found: set[str] = set()
        for name in names:
            kind, _, key = name.partition(":")
            if key and kind in _KINDS and _ENTITY_ID.fullmatch(name):
                found.add(name)
                continue
            found |= self.by_key.get(name, set())
            if _HOST.fullmatch(name):
                found |= self.by_key.get(name.split(".", 1)[0], set())
                found.add(f"{EntityKind.DOMAIN.value}:{name}")
            elif _SHA256.fullmatch(name):
                found.add(f"{EntityKind.FILE.value}:{name}")
            else:
                with contextlib.suppress(ValueError):
                    found.add(f"{EntityKind.IP.value}:{ipaddress.ip_address(name)}")
        return found


async def _known(world: World) -> tuple[_Known, dict[str, dict[str, list[str]]]]:
    """The tenant's entities, and the entity ids of every connector product's events."""
    known = _Known()
    events: dict[str, dict[str, list[str]]] = {}
    for mock in world.suite.all():
        try:
            for item in await mock.fetch_inventory():
                known.add(item.entity_id)
            found = await mock.fetch_events(EPOCH)
        except ConnectorError:
            continue
        events[mock.connector_id] = {e.id: list(e.entity_ids) for e in found}
        for event in found:
            for entity_id in event.entity_ids:
                known.add(entity_id)
    return known, events


def _product(
    mock: MockConnector,
    role: DigestRole,
    known: _Known,
    event_entities: Mapping[str, list[str]],
) -> ProductDigest:
    """One product's objects with the entities they resolve to, one level deep: a member
    names another object of the product."""
    snapshot = mock.snapshot()
    raw = _raw_objects(snapshot)
    by_key: dict[str, list[_Raw]] = {}
    for item in raw:
        parts = item.object_id.split("/")
        if len(parts) == 2:
            by_key.setdefault(parts[1].lower(), []).append(item)
    for item in raw:
        item.entity_ids = known.resolve(item.names)
        own = item.object_id.split("/")[1:2]
        for member_name in item.names:
            for other in by_key.get(member_name, []):
                if other is not item and other.object_id.split("/")[1:2] != own:
                    item.entity_ids |= known.resolve(other.names)
    event_ids = snapshot.get("events")
    for event_id in event_ids if isinstance(event_ids, list) else []:
        if isinstance(event_id, str):
            entities = {e.lower() for e in event_entities.get(event_id, [])}
            raw.append(_Raw(_object_id("events", event_id), event_id, entity_ids=entities))
    objects = [
        ObjectDigest(
            id=item.object_id,
            sha256=_hash(_canonical(item.state)),
            entity_ids=sorted(e for e in item.entity_ids if _ENTITY_ID.fullmatch(e))[
                :MAX_OBJECT_ENTITIES
            ],
        )
        for item in raw
    ]
    unique = {o.id: o for o in objects}
    ordered = [unique[k] for k in sorted(unique)]
    return ProductDigest(
        product=mock.connector_id,
        role=role,
        objects=ordered[:MAX_DIGEST_OBJECTS],
        truncated=len(ordered) > MAX_DIGEST_OBJECTS,
    )


def lakehouse_digest(model: DatabricksModel, product: str = LAKEHOUSE_PRODUCT) -> ProductDigest:
    """The lakehouse's objects: a hash of each one's state, never the state."""
    unique: dict[str, ObjectDigest] = {}
    for item in model.digest_objects():
        parts = (
            (item.collection, item.key)
            if item.member is None
            else (
                item.collection,
                item.key,
                item.member,
            )
        )
        object_id = _object_id(*parts)
        entities = sorted({e for e in item.entity_ids if _ENTITY_ID.fullmatch(e)})
        unique[object_id] = ObjectDigest(
            id=object_id,
            sha256=_hash(_canonical(item.state)),
            entity_ids=entities[:MAX_OBJECT_ENTITIES],
        )
    ordered = [unique[k] for k in sorted(unique)]
    return ProductDigest(
        product=product,
        role="connector",
        objects=ordered[:MAX_DIGEST_OBJECTS],
        truncated=len(ordered) > MAX_DIGEST_OBJECTS,
    )


async def world_digest(world: World) -> TenantDigest:
    """The digest of one world: every connector product, the lakehouse, then every signal
    source."""
    known, events = await _known(world)
    connectors = [
        _product(m, "connector", known, events.get(m.connector_id, {})) for m in world.suite.all()
    ]
    sources = [_product(m, "source", known, {}) for m in world.sources.all()]
    products = [*connectors, lakehouse_digest(world.lakehouse), *sources]
    return TenantDigest(tenant_id=world.tenant_id, products=products)


__all__ = ["lakehouse_digest", "world_digest"]
