"""A sighting of a CTI indicator, as KNOTS sends it (ADR 0030 CT6, AN-034). Pure.

This file is the same byte for byte in ``vibesoar_api.cti`` (preview and request) and in
``vibesoar_worker.cti_publish`` (the publish step checks the run again before it sends
anything); ``apps/worker/tests/cti_publish/test_shared_files.py`` fails when they differ.

- **The instance** (:class:`CtiInstance`): two instances of the ``connectors`` version in
  force, read from their non-secret attributes only. The reading instance (``taxii-cti``)
  names ``instanceId``, the read collections and its one ``publishCollections``
  collection; the writer's instance (``taxii-cti-publish``, the push collection's own
  low-privilege identity, CT6) names the ``instanceId`` it writes for and the bank's
  identity (``identityId``, ``identityName``, ``identityCreated``). Neither has a setting
  for ``where_sighted_refs``: it is always that identity (Q4 B). Secret references are the
  broker's, never this module's.
- **The objects** (:func:`build_objects`): the identity object and the sighting, nothing
  else. The sighting's id is a UUIDv5 of the instance, the incident and the indicator
  (:func:`sighting_id`), so a retry never creates a second sighting; the action run's
  idempotency key is that id (:func:`run_key`). ``created_by_ref`` and
  ``where_sighted_refs`` are the identity; ``object_marking_refs`` the outgoing TLP's refs
  only (TLP 2.0 and its TLP 1.0 equivalent, never the marking-definition object); no
  ``observed_data_refs``, no description, no names.
- **The shape check** (:func:`shape_problem`): exactly that shape, nothing more.
- **The leak check** (:func:`leaks`): no value of an internal entity of the incident
  (:func:`internal_values`: host names, IPs of the bank, logins, mail addresses and what
  the graph marks internal) appears in any text of the objects
  (``sighting_leaks_internal_value``).

Logs and errors carry reason codes only, never a value.
"""

import hashlib
import ipaddress
import json
import re
import uuid
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import (
    NEVER_LEAVES,
    STIX_ID_PATTERN,
    TLP_RANK,
    Tlp,
    is_stix_id,
    outgoing_marking_refs,
)
from vibesoar_contracts.enums import EntityKind

CONNECTOR_ID: Final = "taxii-cti"
"""The reading instance's connector (the read-back's queries)."""
PUBLISH_CONNECTOR_ID: Final = "taxii-cti-publish"
"""The push collection's writer (the POST and its status)."""
WRAPPER_ID: Final = "cti-sightings"
"""The publish step's own connector id in the action engine (``vibesoar_worker.cti_publish``):
never ``taxii-cti-publish``, so no Act notebook of that definition runs in its place."""
ACTION_ID: Final = "cti.publish_objects"
KEY_PREFIX: Final = "cti-sighting:"
"""The idempotency key of a sighting's action run: ``cti-sighting:<the sighting's UUID>``.
It holds ``:``, so no client key (``createActionRun``) can take or pre-empt it."""
SIGHTING_NAMESPACE: Final = uuid.UUID("6c1d7f0e-3a52-5b8e-9d41-2f7a0c9e4b16")
"""The namespace of sighting ids (fictional, fixed: changing it would create second
sightings)."""
SPEC_VERSION: Final = "2.1"
IDENTITY_CLASS: Final = "organization"

SIGHTING_REQUIRED: Final = frozenset(
    {
        "type",
        "spec_version",
        "id",
        "created",
        "modified",
        "created_by_ref",
        "sighting_of_ref",
        "where_sighted_refs",
        "count",
        "object_marking_refs",
    }
)
SIGHTING_ALLOWED: Final = SIGHTING_REQUIRED | {"first_seen", "last_seen"}
"""Everything a KNOTS sighting may say: no ``observed_data_refs``, no ``description``,
no ``summary``, no custom property."""

_TIMESTAMP: Final = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
_STIX_ID: Final = re.compile(STIX_ID_PATTERN)
_NAME: Final = re.compile(r"^[^\x00-\x1f\x7f]{1,200}$")
_COLLECTION: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~-]{0,127}$")
_INSTANCE: Final = re.compile(r"^[a-z][a-z0-9-]{1,63}$")


class Refusal:
    """The reason codes of :class:`vibesoar_contracts.cti.SightingRefusal` this module
    returns, plus the shape codes of the publish step."""

    LEAKS: Final = "sighting_leaks_internal_value"
    NO_PUBLISH_COLLECTION: Final = "no_publish_collection"
    TLP_NEVER_LEAVES: Final = "tlp_never_leaves"
    SHAPE: Final = "sighting_shape_refused"


def stix_time(value: datetime) -> str:
    """A STIX timestamp in UTC with millisecond precision (STIX 2.1 section 3.2)."""
    utc = value.astimezone(UTC)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def parse_stix_time(value: str) -> datetime | None:
    if not _TIMESTAMP.fullmatch(value):
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    except ValueError:
        return None


@dataclass(frozen=True, repr=False)
class CtiInstance:
    """What a sighting needs from the ``taxii-cti`` instance: ids and names, never a
    secret (the writer's reference is resolved by the publish step only)."""

    instance_id: str
    publish_collection: str
    read_collections: tuple[str, ...]
    identity_id: str
    identity_name: str
    identity_created: datetime
    enabled: bool = True

    def __repr__(self) -> str:
        return f"CtiInstance({self.instance_id!r}, enabled={self.enabled})"


def _ids(raw: str | None) -> tuple[str, ...]:
    if raw is None:
        return ()
    return tuple(dict.fromkeys(part.strip() for part in raw.split(",") if part.strip()))


def instance_from_attributes(
    reader: Mapping[str, str], writer: Mapping[str, str], *, enabled: bool = True
) -> CtiInstance | None:
    """The instance, or ``None`` (``no_publish_collection``) unless the reading instance
    names exactly one publish collection, the writer's instance names the same
    ``instanceId`` and a well-formed identity. Two publish collections would need two
    writer identities (CT6); one writer instance stands for one collection."""
    publish = _ids(reader.get("publishCollections"))
    reads = _ids(reader.get("readCollections"))
    instance_id = reader.get("instanceId", "")
    identity_id = writer.get("identityId", "")
    name = writer.get("identityName", "")
    created = parse_stix_time(writer.get("identityCreated", ""))
    if (
        writer.get("instanceId") != instance_id
        or len(publish) != 1
        or not _COLLECTION.fullmatch(publish[0])
        or not all(_COLLECTION.fullmatch(c) for c in reads)
        or not _INSTANCE.fullmatch(instance_id)
        or not is_stix_id(identity_id, of_type="identity")
        or not _NAME.fullmatch(name)
        or name != name.strip()
        or created is None
    ):
        return None
    return CtiInstance(
        instance_id=instance_id,
        publish_collection=publish[0],
        read_collections=reads,
        identity_id=identity_id,
        identity_name=name,
        identity_created=created,
        enabled=enabled,
    )


def sighting_id(instance_id: str, ticket_id: str, indicator_id: str) -> str:
    """``sighting--<UUIDv5>`` of the instance, the incident and the indicator."""
    name = json.dumps([instance_id, ticket_id, indicator_id], separators=(",", ":"))
    return f"sighting--{uuid.uuid5(SIGHTING_NAMESPACE, name)}"


def run_key(sighting: str) -> str:
    """The action run's idempotency key for a sighting id."""
    return KEY_PREFIX + sighting.split("--", 1)[1]


def sighting_of_key(key: str) -> str | None:
    """The sighting id a run key names, or ``None`` for a key of another module."""
    if not key.startswith(KEY_PREFIX):
        return None
    candidate = "sighting--" + key[len(KEY_PREFIX) :]
    return candidate if is_stix_id(candidate, of_type="sighting") else None


def sighting_tlp(outgoing: Tlp, indicator: Tlp | None) -> Tlp | None:
    """The sighting's TLP: the outgoing TLP, never lower than the indicator's (a sighting
    of an AMBER indicator is never GREEN). ``None`` when the result never leaves the bank
    (AMBER+STRICT or RED, ``tlp_never_leaves``)."""
    found = outgoing if indicator is None else max(outgoing, indicator, key=TLP_RANK.__getitem__)
    return None if found in NEVER_LEAVES else found


@dataclass(frozen=True)
class Evidence:
    """What the incident's evidence says about the indicator's entity: the signals of the
    incident that name it (count, first and last ``observedAt``, newest ``receivedAt``).
    Without such a signal the incident itself is the one sighting, without times."""

    count: int = 1
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    newest: datetime | None = None


def identity_object(instance: CtiInstance, tlp: Tlp) -> dict[str, JsonValue]:
    created = stix_time(instance.identity_created)
    refs: list[JsonValue] = list(outgoing_marking_refs(tlp))
    return {
        "type": "identity",
        "spec_version": SPEC_VERSION,
        "id": instance.identity_id,
        "created": created,
        "modified": created,
        "name": instance.identity_name,
        "identity_class": IDENTITY_CLASS,
        "object_marking_refs": refs,
    }


def build_objects(
    instance: CtiInstance,
    *,
    ticket_id: str,
    ticket_created: datetime,
    indicator_id: str,
    tlp: Tlp,
    evidence: Evidence,
) -> list[dict[str, JsonValue]]:
    """The envelope's objects: the identity and the sighting (CT6). ``created`` is the
    incident's creation; ``modified`` moves with the evidence, so new evidence is a new
    version of the same sighting."""
    created = ticket_created.astimezone(UTC)
    times = [t for t in (created, evidence.last_seen, evidence.newest) if t is not None]
    modified = max(times)
    identity = identity_object(instance, tlp)
    sighting: dict[str, JsonValue] = {
        "type": "sighting",
        "spec_version": SPEC_VERSION,
        "id": sighting_id(instance.instance_id, ticket_id, indicator_id),
        "created": stix_time(created),
        "modified": stix_time(modified),
        "created_by_ref": instance.identity_id,
        "sighting_of_ref": indicator_id,
        "where_sighted_refs": [instance.identity_id],
        "count": evidence.count,
    }
    if evidence.first_seen is not None:
        sighting["first_seen"] = stix_time(evidence.first_seen)
    if evidence.last_seen is not None:
        sighting["last_seen"] = stix_time(evidence.last_seen)
    refs: list[JsonValue] = list(outgoing_marking_refs(tlp))
    sighting["object_marking_refs"] = refs
    return [identity, sighting]


def canonical(objects: Sequence[Mapping[str, JsonValue]]) -> bytes:
    return json.dumps(
        {"objects": [dict(o) for o in objects]},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def envelope_sha256(objects: Sequence[Mapping[str, JsonValue]]) -> str:
    """SHA-256 of the envelope's canonical JSON: what the preview shows and the request
    names."""
    return hashlib.sha256(canonical(objects)).hexdigest()


def the_sighting(objects: Sequence[Mapping[str, JsonValue]]) -> Mapping[str, JsonValue] | None:
    found = [o for o in objects if o.get("type") == "sighting"]
    return found[0] if len(found) == 1 else None


def shape_problem(objects: Sequence[Mapping[str, JsonValue]], instance: CtiInstance) -> str | None:
    """``None`` when ``objects`` are exactly a KNOTS sighting of this instance: the
    instance's identity object and one sighting by it, sighted by it, with the TLP refs of
    one TLP that may leave on both, and nothing else. Otherwise the reason code."""
    sighting = the_sighting(objects)
    if len(objects) != 2 or sighting is None:
        return Refusal.SHAPE
    refs = sighting.get("object_marking_refs")
    tlp = outgoing_tlp_of(refs)
    if tlp is None:
        return Refusal.TLP_NEVER_LEAVES
    identity = [o for o in objects if o is not sighting]
    if len(identity) != 1 or dict(identity[0]) != identity_object(instance, tlp):
        return Refusal.SHAPE
    keys = set(sighting)
    if not keys >= SIGHTING_REQUIRED or not keys <= SIGHTING_ALLOWED:
        return Refusal.SHAPE
    count = sighting.get("count")
    if (
        sighting.get("spec_version") != SPEC_VERSION
        or not is_stix_id(sighting.get("id"), of_type="sighting")
        or not is_stix_id(sighting.get("sighting_of_ref"), of_type="indicator")
        or sighting.get("created_by_ref") != instance.identity_id
        or sighting.get("where_sighted_refs") != [instance.identity_id]
        or not isinstance(count, int)
        or isinstance(count, bool)
        or not 0 <= count <= 999_999_999
    ):
        return Refusal.SHAPE
    times = {k: sighting.get(k) for k in ("created", "modified", "first_seen", "last_seen")}
    parsed: dict[str, datetime] = {}
    for key, value in times.items():
        if value is None and key in {"first_seen", "last_seen"}:
            continue
        stamp = parse_stix_time(value) if isinstance(value, str) else None
        if stamp is None:
            return Refusal.SHAPE
        parsed[key] = stamp
    if parsed["modified"] < parsed["created"]:
        return Refusal.SHAPE
    if (
        "first_seen" in parsed
        and "last_seen" in parsed
        and (parsed["last_seen"] < parsed["first_seen"])
    ):
        return Refusal.SHAPE
    return None


def outgoing_tlp_of(refs: JsonValue) -> Tlp | None:
    if not isinstance(refs, list):
        return None
    for tlp in Tlp:
        if tlp in NEVER_LEAVES:
            continue
        if refs == list(outgoing_marking_refs(tlp)):
            return tlp
    return None


ALWAYS_INTERNAL: Final = frozenset(
    {
        EntityKind.USER,
        EntityKind.DEVICE,
        EntityKind.MAIL,
        EntityKind.PROCESS,
        EntityKind.SHARE,
        EntityKind.GROUP,
        EntityKind.FIREWALL_RULE,
        EntityKind.ZONE,
        EntityKind.SERVICE,
        EntityKind.SERVICE_INSTANCE,
    }
)
"""Kinds that are always the bank's own: people, devices, mails, processes, shares,
groups, firewall rules, zones and services. IPs and domains are internal when the graph
says so (:func:`internal_values`); files, vulnerabilities and applications are not."""
IDENTIFYING_KEYS: Final = frozenset(
    {
        "sAMAccountName",
        "userPrincipalName",
        "mail",
        "loggedOnUser",
        "hostName",
        "fqdn",
        "ipAddress",
        "networkMessageId",
        "internetMessageId",
        "recipientEmailAddress",
        "server",
        "path",
        "login",
        "upn",
        "email",
        "displayName",
    }
)
"""Attributes whose text values name the entity, whatever they look like."""
MIN_VALUE: Final = 3
SHORT_VALUE: Final = 6
"""A value shorter than this matches whole words only, so a three-letter login does not
match inside ``organization``."""
_MAIL: Final = re.compile(r"^[^@\s]{1,64}@[a-z0-9.-]{1,253}$", re.IGNORECASE)
_HOST: Final = re.compile(
    r"^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
    r"\.[a-z][a-z0-9-]{0,62}$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class EntityFacts:
    """One node of the incident's neighbourhood, as the graph holds it."""

    id: str
    kind: str
    display_name: str
    attributes: Mapping[str, JsonValue] = field(default_factory=dict)
    aliases: tuple[str, ...] = ()

    @property
    def key(self) -> str:
        return self.id.split(":", 1)[1] if ":" in self.id else self.id


def _texts(value: JsonValue) -> Iterator[tuple[str | None, str]]:
    """Every text leaf of an attribute value, with the attribute key that holds it."""
    stack: list[tuple[str | None, JsonValue]] = [(None, value)]
    while stack:
        key, item = stack.pop()
        if isinstance(item, str):
            yield key, item
        elif isinstance(item, list):
            stack.extend((key, child) for child in item)
        elif isinstance(item, dict):
            stack.extend((str(k), child) for k, child in item.items())


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _identifying(key: str | None, text: str) -> bool:
    return (
        (key is not None and key in IDENTIFYING_KEYS)
        or _is_ip(text)
        or _MAIL.fullmatch(text) is not None
        or _HOST.fullmatch(text) is not None
    )


def _networks(zones: Iterable[EntityFacts]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The bank's networks: every zone's ``network`` except a default route."""
    found: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for zone in zones:
        raw = zone.attributes.get("network")
        if not isinstance(raw, str):
            continue
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if network.prefixlen > 0:
            found.append(network)
    return found


def _in_networks(
    text: str, networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]
) -> bool:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return any(address.version == n.version and address in n for n in networks)


def _domains(entities: Iterable[EntityFacts]) -> set[str]:
    """The bank's own domains: those of its users' sign-in and mail addresses and of its
    devices' FQDNs, with their parents of two labels or more (never a mail's sender,
    which may be the attacker's)."""
    found: set[str] = set()
    for entity in entities:
        if entity.kind == EntityKind.USER:
            for key in ("userPrincipalName", "mail", "upn", "email"):
                value = entity.attributes.get(key)
                if isinstance(value, str) and "@" in value:
                    found.add(value.rsplit("@", 1)[1].lower())
        elif entity.kind == EntityKind.DEVICE:
            value = entity.attributes.get("fqdn")
            if isinstance(value, str) and "." in value:
                found.add(value.split(".", 1)[1].lower())
    parents = {
        ".".join(labels[i:])
        for domain in found
        for labels in [domain.split(".")]
        for i in range(len(labels) - 1)
    }
    return {d for d in parents if _HOST.fullmatch(d)}


def is_internal(
    entity: EntityFacts,
    networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
    device_ips: frozenset[str],
    domains: frozenset[str],
) -> bool:
    if entity.attributes.get("internal") is True or entity.kind in ALWAYS_INTERNAL:
        return True
    if entity.kind == EntityKind.IP:
        return (
            entity.key.lower() in device_ips
            or _in_networks(entity.key, networks)
            or isinstance(entity.attributes.get("hostName"), str)
        )
    if entity.kind == EntityKind.DOMAIN:
        name = entity.key.lower()
        return any(name == d or name.endswith("." + d) for d in domains)
    return False


def internal_values(
    entities: Sequence[EntityFacts], zones: Sequence[EntityFacts]
) -> frozenset[str]:
    """The texts that must never leave: of every internal entity of the incident and its
    neighbourhood, its key, display name, aliases and every identifying attribute value
    (host names, IP addresses, logins, mail addresses, message ids), lower case; and the
    bank's own domains."""
    networks = _networks(zones)
    devices = [e for e in entities if e.kind == EntityKind.DEVICE]
    device_ips = frozenset(
        str(v).lower()
        for d in devices
        for k, v in _texts(dict(d.attributes))
        if k == "ipAddress" and _is_ip(v)
    )
    domains = frozenset(_domains(entities))
    found: set[str] = set(domains)
    for entity in entities:
        if not is_internal(entity, networks, device_ips, domains):
            continue
        found.update((entity.key, entity.display_name))
        found.update(a.split(":", 1)[1] if ":" in a else a for a in entity.aliases)
        for key, text in _texts(dict(entity.attributes)):
            if _identifying(key, text):
                found.add(text)
    return frozenset(v.strip().lower() for v in found if len(v.strip()) >= MIN_VALUE)


def _free_texts(value: JsonValue) -> Iterator[str]:
    """Every key and text of the objects, except STIX ids and STIX timestamps (they hold
    no free text, and their hex digits would match short values by chance)."""
    for key, text in _texts(value):
        if key is not None:
            yield key
        if _STIX_ID.fullmatch(text) or _TIMESTAMP.fullmatch(text):
            continue
        yield text


def leaks(objects: Sequence[Mapping[str, JsonValue]], values: frozenset[str]) -> bool:
    """Whether any text of ``objects`` contains an internal value
    (``sighting_leaks_internal_value``). Case-insensitive; a short value matches whole
    words only."""
    texts = [t.lower() for t in _free_texts([dict(o) for o in objects])]
    for value in values:
        if len(value) < SHORT_VALUE:
            pattern = re.compile(rf"(?<![a-z0-9]){re.escape(value)}(?![a-z0-9])")
            if any(pattern.search(t) for t in texts):
                return True
        elif any(value in t for t in texts):
            return True
    return False


__all__ = [
    "ACTION_ID",
    "ALWAYS_INTERNAL",
    "CONNECTOR_ID",
    "KEY_PREFIX",
    "PUBLISH_CONNECTOR_ID",
    "WRAPPER_ID",
    "CtiInstance",
    "EntityFacts",
    "Evidence",
    "Refusal",
    "build_objects",
    "canonical",
    "envelope_sha256",
    "identity_object",
    "instance_from_attributes",
    "internal_values",
    "is_internal",
    "leaks",
    "outgoing_tlp_of",
    "parse_stix_time",
    "run_key",
    "shape_problem",
    "sighting_id",
    "sighting_of_key",
    "sighting_tlp",
    "stix_time",
    "the_sighting",
]
