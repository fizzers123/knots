"""The firewall rules and zones a network section shows, resolved into the entity graph (BD-006).

The network section reads the rules on a ticket's paths straight from the firewall. A rule
can therefore be on the work item ("Rule #61 · No request") before the rulebase import
(``importFirewallRulebase``) put it into the entity graph: a rule created on the firewall
since the last import, or one a demo story planted. Its links would open an empty drawer
("This entity does not exist"). So after the sections, the run resolves what the section
shows, the way the first import would:

- **Rules**: each rule of ``rules[]`` the graph does not know becomes a ``firewall_rule``
  node (``Rule #61 <name>``, source ``fortigate``, classification ``internal``, as the
  import writes it) with the firewall's view: ``policy`` (the normalized ``RuleSnapshot``,
  when the address objects resolve), ``firewall``, ``service``, ``hitCount``, ``lastHit``
  and ``comments``. A rule the graph knows keeps its attributes (the import and verified
  changes own them); only keys it lacks are added.
- **Zones**: each zone a rule or the NAC names (``zone:srv-payments-test``) becomes a
  ``zone`` node if unknown; edges rule ``located_in`` its source zone and ``allowed_by``
  its destination zone (the import's edges).
- **Provenance**, only for a rule without a row: taken from the firewall's report as the
  first import takes it. A request ticket, business owner or technical owner group that
  KNOTS does not know is not recorded, so the rule counts as orphaned ("No request");
  next review one year after the rule's creation (or now, if the firewall gives none).
  Enrichment opens no ticket: the rulebase import opens the recertification (FW-RCT) of
  an orphaned rule.

**Users (FT-091).** The same holds for the people the identity sections show. A user the
directory (``access``, Active Directory) or Entra ID (``identity_risk``) found for the
ticket is a person of the bank, but only detection created ``user:`` nodes, from the
entities of an alert it ingested. A work item whose alerts KNOTS never ingested (a seeded
history story: SEC-INC-48198's departing relationship manager ``u10227``) showed the user
in its sections, while the graph did not know them: their entity page was empty, and
KNOTS Simple UEBA skipped them as ``not_in_graph`` (it scores only users of the graph,
which owns identity resolution). So each user a directory section **found** (``users[]``,
never ``notFound``) becomes a ``user`` node if unknown: the directory's display name
(``account.displayName``, ``user.displayName``; else the login), classification
``internal`` (as the seed and detection write people), the section's connector as source.
A known user keeps everything; only the source is added once.

Every new or changed node and every new edge writes one outbox event
(``entity.upserted``, ``entity.edge_upserted``) without attribute values; the audit
writer records it. No ticket data reaches a node: only what the firewall reported about
its own objects, and the directory's display name of a person.
"""

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ContextSectionKind, EdgeKind, EntityKind
from vibesoar_contracts.firewall import AddressObject, RuleSnapshot
from vibesoar_contracts.ids import TICKET_ID_PATTERN
from vibesoar_db import models as db
from vibesoar_worker.enrichment.rules import normalise_rule
from vibesoar_worker.enrichment.subjects import normalise

FIREWALL_CONNECTOR = "fortigate"
"""The connector of the network section's firewall part: the rules' source."""
NAC_CONNECTOR = "fortinac"
DEFAULT_CLASSIFICATION = "internal"
"""Rulebase metadata is internal, as the rulebase import and the seed write it."""
REVIEW_INTERVAL = timedelta(days=365)
"""Rules are recertified yearly (``vibesoar_api.firewall.importer.REVIEW_INTERVAL``)."""
MAX_RULES = 50
"""At most as many rules as the section holds (``sections.ITEM_LIMIT``)."""
ANY_ZONE = "any"
ALL_SERVICES = "ALL"
SERVICE_PORTS: dict[str, frozenset[int]] = {
    "SMB": frozenset({445}),
    "HTTPS": frozenset({443}),
    "HTTP": frozenset({80}),
    "PROXY": frozenset({8080}),
    "SSH": frozenset({22}),
    "RDP": frozenset({3389}),
    "DNS": frozenset({53}),
}
"""Ports per service name, as ``vibesoar_api.firewall.fortigate``. An unknown service
counts as every port (conservative)."""

_SLUG = re.compile(r"[^a-z0-9._-]+")
_ZONE_ID = re.compile(r"^zone:[a-z0-9][a-z0-9._-]{0,120}$")
_TICKET_ID = re.compile(TICKET_ID_PATTERN)

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def zone_id(interface: str) -> str | None:
    """``Srv-Payments-Test`` -> ``zone:srv-payments-test``; ``any`` (every zone) and names
    that give no valid id -> ``None``. Same slug as the rulebase import."""
    if interface.strip().lower() == ANY_ZONE:
        return None
    candidate = "zone:" + _SLUG.sub("-", interface.strip().lower()).strip("-")
    return candidate if _ZONE_ID.match(candidate) else None


def ports_for(services: Iterable[str]) -> list[int] | None:
    """The ports a service list allows, ``None`` for every port."""
    ports: set[int] = set()
    for service in services:
        known = SERVICE_PORTS.get(service)
        if service == ALL_SERVICES or known is None:
            return None
        ports |= known
    return sorted(ports)


def _network(value: JsonValue | None) -> Network | None:
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_network(value.replace(" ", "/"), strict=False)
    except ValueError:
        return None


def _text(value: JsonValue | None) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _int(value: JsonValue | None) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _names(value: JsonValue | None) -> list[str]:
    if not isinstance(value, list):
        return []
    return [name for item in value if (name := _text(item)) is not None]


def _dicts(value: JsonValue | None) -> list[Mapping[str, JsonValue]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


class AddressBook:
    """The firewall's address objects (``address_objects``) by name, resolved to
    networks; a group expands to its members. FQDN and unknown objects resolve to nothing."""

    def __init__(self, objects: Iterable[Mapping[str, JsonValue]]) -> None:
        self._networks: dict[str, Network] = {}
        self._groups: dict[str, list[str]] = {}
        for item in objects:
            name = _text(item.get("name"))
            if name is None:
                continue
            network = _network(item.get("subnet")) if item.get("type") == "ipmask" else None
            if network is not None:
                self._networks[name] = network
            for group in _names(item.get("memberOf")):
                self._groups.setdefault(group, []).append(name)

    def resolve(self, names: Iterable[str]) -> list[AddressObject] | None:
        """The objects as named in the rule, or ``None`` if one of them does not resolve
        (the snapshot would claim the rule matches less than it does)."""
        resolved: dict[str, AddressObject] = {}
        for name in names:
            members = self._groups.get(name, [name])
            for member in members:
                network = self._networks.get(member)
                if network is None:
                    return None
                try:
                    resolved[member] = AddressObject(name=member, network=str(network))
                except ValidationError:
                    return None
        return list(resolved.values()) if resolved else None


def rule_snapshot(rule: Mapping[str, JsonValue], book: AddressBook) -> dict[str, JsonValue] | None:
    """The normalized rule (``RuleSnapshot``, camelCase JSON) of one section rule, or
    ``None`` if the firewall's answer does not give a complete one."""
    policy_id = _int(rule.get("policyId"))
    name = _text(rule.get("name"))
    src_zones, dst_zones = _names(rule.get("srcZones")), _names(rule.get("dstZones"))
    services = _names(rule.get("services"))
    sources = book.resolve(_names(rule.get("sources")))
    destinations = book.resolve(_names(rule.get("destinations")))
    if policy_id is None or name is None or not src_zones or not dst_zones or not services:
        return None
    if sources is None or destinations is None:
        return None
    try:
        snapshot = RuleSnapshot.model_validate(
            {
                "policyId": policy_id,
                "name": name,
                "sourceZoneId": zone_id(src_zones[0]),
                "destinationZoneId": zone_id(dst_zones[0]),
                "sourceAddresses": [a.model_dump(mode="json") for a in sources],
                "destinationAddresses": [a.model_dump(mode="json") for a in destinations],
                "services": services,
                "ports": ports_for(services),
                "action": _text(rule.get("action")),
                "enabled": _text(rule.get("status")) != "disable",
            }
        )
    except ValidationError:
        return None
    dumped: dict[str, JsonValue] = snapshot.model_dump(mode="json", by_alias=True)
    return dumped


@dataclass(frozen=True)
class ZoneSeen:
    entity_id: str
    display_name: str
    source: str


@dataclass(frozen=True)
class RuleSeen:
    entity_id: str
    display_name: str
    attributes: dict[str, JsonValue]
    source_zones: tuple[str, ...]
    destination_zones: tuple[str, ...]
    provenance: Mapping[str, JsonValue]


@dataclass(frozen=True)
class NetworkObjects:
    rules: list[RuleSeen]
    zones: list[ZoneSeen]


def _zone_ids(names: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(z for name in names if (z := zone_id(name)) is not None))


def network_objects(data: Mapping[str, JsonValue]) -> NetworkObjects:
    """The rules and zones of a network section's data; malformed items are left out."""
    rules: list[RuleSeen] = []
    zones: dict[str, ZoneSeen] = {}
    for rule in _dicts(data.get("rules"))[:MAX_RULES]:
        rule_id = _text(rule.get("entityId"))
        if rule_id is None or normalise_rule(rule_id) is None or rule_id != rule_id.lower():
            continue
        src_names, dst_names = _names(rule.get("srcZones")), _names(rule.get("dstZones"))
        for zone_name in (*src_names, *dst_names):
            found = zone_id(zone_name)
            if found is not None and found not in zones:
                zones[found] = ZoneSeen(found, zone_name[:300], FIREWALL_CONNECTOR)
        policy_id = _int(rule.get("policyId"))
        name = _text(rule.get("name"))
        label = f"Rule #{policy_id}" if policy_id is not None else rule_id.split(":", 1)[1]
        attributes: dict[str, JsonValue] = {"classification": DEFAULT_CLASSIFICATION}
        snapshot = rule.get("policy")
        if isinstance(snapshot, dict):
            attributes["policy"] = snapshot
        for key in ("firewall", "hitCount", "lastHit", "comments"):
            value = rule.get(key)
            if value is not None and not isinstance(value, dict | list):
                attributes[key] = value
        services = _names(rule.get("services"))
        if services:
            attributes["service"] = ", ".join(services)
        provenance = rule.get("provenance")
        rules.append(
            RuleSeen(
                entity_id=rule_id,
                display_name=(f"{label} {name}" if name is not None else label)[:300],
                attributes=attributes,
                source_zones=_zone_ids(src_names),
                destination_zones=_zone_ids(dst_names),
                provenance=provenance if isinstance(provenance, dict) else {},
            )
        )
    for host in _dicts(data.get("nac")):
        found = _text(host.get("zoneId"))
        if found is not None and _ZONE_ID.match(found) and found not in zones:
            zones[found] = ZoneSeen(found, found.split(":", 1)[1], NAC_CONNECTOR)
    return NetworkObjects(rules, list(zones.values()))


USER_SECTIONS: dict[ContextSectionKind, str] = {
    ContextSectionKind.ACCESS: "account",
    ContextSectionKind.IDENTITY_RISK: "user",
}
"""The sections that look users up in a directory, and the key of each found user's
directory record (``access``: the Active Directory account, ``identity_risk``: the Entra
ID user), whose ``displayName`` names the node."""


@dataclass(frozen=True)
class UserSeen:
    entity_id: str
    display_name: str
    source: str
    company: str | None = None
    """The directory's ``company`` of an Active Directory account (``access``): the user's
    legal entity, which an insider case checks (ADR 0029 IRG8, AN-026). Added to a node
    that lacks it; a value the node holds is never replaced."""


def directory_users(
    kind: ContextSectionKind, source: str, data: Mapping[str, JsonValue]
) -> list[UserSeen]:
    """The users a directory section's ``data`` found (FT-091), in its order. Users it did
    not find (``notFound``), malformed ids and any other section kind are left out."""
    record_key = USER_SECTIONS.get(kind)
    if record_key is None:
        return []
    found: dict[str, UserSeen] = {}
    for user in _dicts(data.get("users")):
        raw = _text(user.get("userId"))
        entity_id = normalise(raw) if raw is not None else None
        if entity_id is None or entity_id != raw or not entity_id.startswith("user:"):
            continue
        record = user.get(record_key)
        name = _text(record.get("displayName")) if isinstance(record, dict) else None
        company = (
            _text(record.get("company"))
            if isinstance(record, dict) and kind is ContextSectionKind.ACCESS
            else None
        )
        login = entity_id.split(":", 1)[1]
        found.setdefault(
            entity_id,
            UserSeen(entity_id, (name or login)[:300], source, company[:200] if company else None),
        )
    return list(found.values())


@dataclass
class GraphReport:
    created: list[str] = field(default_factory=list)
    """Nodes created in this run (rules and zones, or users), in the section's order."""
    updated: list[str] = field(default_factory=list)
    edges_created: int = 0
    provenance_created: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return bool(self.created or self.updated or self.edges_created or self.provenance_created)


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


async def _canonical(session: AsyncSession, entity_id: str) -> str | None:
    via_alias = await session.scalar(
        select(db.EntityAlias.entity_id).where(db.EntityAlias.alias == entity_id)
    )
    if via_alias is not None:
        return via_alias
    return await session.scalar(select(db.Entity.id).where(db.Entity.id == entity_id))


async def _upsert(
    session: AsyncSession,
    report: GraphReport,
    *,
    entity_id: str,
    kind: EntityKind,
    display_name: str,
    attributes: dict[str, JsonValue],
    source: str,
    now: datetime,
    fill: bool = True,
    fill_keys: frozenset[str] = frozenset(),
) -> str:
    """Create the node if the graph does not know it; else add only the attribute keys
    (unless ``fill`` is off: then only those of ``fill_keys``) and the source it lacks.
    A node a concurrent run created meanwhile is merged as a known one. Returns the
    canonical id."""
    canonical = await _canonical(session, entity_id)
    if canonical is None:
        created = await session.scalar(
            insert(db.Entity)
            .values(
                id=entity_id,
                kind=kind,
                display_name=display_name,
                attributes=attributes,
                sources=[source],
            )
            .on_conflict_do_nothing(index_elements=[db.Entity.id])
            .returning(db.Entity.id)
        )
        added = await session.scalars(
            insert(db.EntityAlias)
            .values(alias=entity_id, entity_id=entity_id, source=source)
            .on_conflict_do_nothing(index_elements=[db.EntityAlias.alias])
            .returning(db.EntityAlias.alias)
        )
        aliases_added = len(list(added))
        if created is not None:
            report.created.append(entity_id)
            _event(
                session,
                "entity.upserted",
                entity_id,
                {"source": source, "created": True, "aliasesAdded": aliases_added},
            )
            return entity_id
        canonical = entity_id
    row = await session.scalar(
        select(db.Entity)
        .where(db.Entity.id == canonical)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        return canonical
    missing = {
        key: value
        for key, value in attributes.items()
        if key not in row.attributes and (fill or key in fill_keys)
    }
    sources = row.sources if source in row.sources else [*row.sources, source]
    if missing or sources != row.sources:
        row.attributes = {**row.attributes, **missing}
        row.sources = sources
        row.updated_at = now
        report.updated.append(canonical)
        _event(
            session,
            "entity.upserted",
            canonical,
            {"source": source, "created": False, "aliasesAdded": 0},
        )
    return canonical


async def _edge(
    session: AsyncSession, report: GraphReport, from_id: str, to_id: str, kind: EdgeKind
) -> None:
    inserted = await session.scalar(
        insert(db.Edge)
        .values(from_id=from_id, to_id=to_id, kind=kind, sources=[FIREWALL_CONNECTOR])
        .on_conflict_do_nothing(index_elements=[db.Edge.from_id, db.Edge.to_id, db.Edge.kind])
        .returning(db.Edge.id)
    )
    if inserted is None:
        return
    report.edges_created += 1
    _event(
        session,
        "entity.edge_upserted",
        from_id,
        {"to": to_id, "kind": kind.value, "source": FIREWALL_CONNECTOR, "created": True},
    )


async def _provenance(
    session: AsyncSession,
    report: GraphReport,
    rule_id: str,
    reported: Mapping[str, JsonValue],
    now: datetime,
) -> None:
    """The first provenance of a rule, from the firewall's report (see the module doc)."""
    if await session.scalar(
        select(db.Provenance.object_id).where(db.Provenance.object_id == rule_id)
    ):
        return
    request = _text(reported.get("requestTicketId"))
    owner = _text(reported.get("businessOwnerId"))
    group = _text(reported.get("technicalOwnerGroupId"))
    if request is not None and (
        not _TICKET_ID.match(request)
        or await session.scalar(select(db.Ticket.id).where(db.Ticket.id == request)) is None
    ):
        request = None
    if owner is not None and (
        await session.scalar(select(db.User.id).where(db.User.id == owner)) is None
    ):
        owner = None
    if group is not None and (
        await session.scalar(select(db.AssignmentGroup.id).where(db.AssignmentGroup.id == group))
        is None
    ):
        group = None
    created_at = _created_at(reported.get("createdAt"))
    reason = _text(reported.get("reason")) or ""
    inserted = await session.scalar(
        insert(db.Provenance)
        .values(
            object_id=rule_id,
            request_ticket_id=request,
            business_owner_id=owner,
            technical_owner_group_id=group,
            reason=reason[:2000],
            next_review_at=(created_at or now) + REVIEW_INTERVAL,
        )
        .on_conflict_do_nothing(index_elements=[db.Provenance.object_id])
        .returning(db.Provenance.object_id)
    )
    if inserted is not None:
        report.provenance_created.append(rule_id)


def _created_at(value: JsonValue | None) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


async def resolve_network(
    session: AsyncSession, data: Mapping[str, JsonValue], now: datetime
) -> GraphReport:
    """Resolve the rules and zones of a network section's ``data`` into the graph.
    Runs in the caller's transaction (system scope)."""
    seen = network_objects(data)
    report = GraphReport()
    zone_of: dict[str, str] = {}
    for zone in seen.zones:
        zone_of[zone.entity_id] = await _upsert(
            session,
            report,
            entity_id=zone.entity_id,
            kind=EntityKind.ZONE,
            display_name=zone.display_name,
            attributes={"classification": DEFAULT_CLASSIFICATION},
            source=zone.source,
            now=now,
        )
    for rule in seen.rules:
        rule_id = await _upsert(
            session,
            report,
            entity_id=rule.entity_id,
            kind=EntityKind.FIREWALL_RULE,
            display_name=rule.display_name,
            attributes=rule.attributes,
            source=FIREWALL_CONNECTOR,
            now=now,
        )
        for zones, kind in (
            (rule.source_zones, EdgeKind.LOCATED_IN),
            (rule.destination_zones, EdgeKind.ALLOWED_BY),
        ):
            for zone_ref in zones:
                await _edge(session, report, rule_id, zone_of.get(zone_ref, zone_ref), kind)
        await _provenance(session, report, rule_id, rule.provenance, now)
    await session.flush()
    return report


async def resolve_users(
    session: AsyncSession, users: Iterable[UserSeen], now: datetime
) -> GraphReport:
    """Resolve the users the directory sections found into the graph (FT-091).
    Runs in the caller's transaction (system scope). A known node gains only the
    directory's company if it lacks it, nothing else (AN-026)."""
    report = GraphReport()
    for user in users:
        await _upsert(
            session,
            report,
            entity_id=user.entity_id,
            kind=EntityKind.USER,
            display_name=user.display_name,
            attributes={
                "classification": DEFAULT_CLASSIFICATION,
                **({} if user.company is None else {"company": user.company}),
            },
            source=user.source,
            now=now,
            fill=False,
            fill_keys=frozenset({"company"}),
        )
    await session.flush()
    return report
