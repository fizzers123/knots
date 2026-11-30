"""What the graph and the evidence say about one incident, for a sighting (AN-034).

This file is the same byte for byte in ``vibesoar_api.cti`` and in
``vibesoar_worker.cti_publish`` (``apps/worker/tests/cti_publish/test_shared_files.py``).
It reads; it never writes and never returns a value to a caller outside this feature.

- **The incident's entities** (``subjects``): the entities its signals name, the entity
  references of its activity, and the identifiers its title and description quote in
  backticks (``203.0.113.47``, ``device:laptop-zh-0412``), each resolved through
  ``entity_aliases``. A CTI indicator can only be sighted on one of them.
- **Their neighbourhood**: the subjects and every node one edge away. The leak check
  takes the internal values of all of them (a device's logged-on user, a process's host),
  so a sighting never carries a name the incident touches.
- **The zones**: every ``zone`` node, whose networks say which IPs are the bank's.
- **The evidence**: the incident's signals that name the indicator's entity.
"""

import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from pydantic import TypeAdapter
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import Tlp
from vibesoar_contracts.enums import EntityKind
from vibesoar_db import models as db

from .sighting import EntityFacts, Evidence, internal_values

ATTRIBUTE_PREFIX = "cti."
"""``cti.<instance>``: the indicators of one CTI instance on an entity (AN-032)."""
MAX_SUBJECTS = 200
MAX_NEIGHBOURS = 1000
MAX_SIGNALS = 5000
_QUOTED = re.compile(r"`([^`\s]{1,256})`")
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_DOMAIN = re.compile(
    r"^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
    r"\.[a-z][a-z0-9-]{0,62}$"
)
_KINDS = frozenset(k.value for k in EntityKind)
_ATTRIBUTES: TypeAdapter[dict[str, JsonValue]] = TypeAdapter(dict[str, JsonValue])


def quoted_ids(*texts: str) -> list[str]:
    """Entity ids quoted in backticks: ``kind:key`` ids of a known kind, IP addresses,
    domain names and SHA-256 hashes, lower case."""
    found: list[str] = []
    for text in texts:
        for raw in _QUOTED.findall(text):
            value = raw.strip().lower()
            kind, colon, key = value.partition(":")
            if colon and kind in _KINDS and key:
                found.append(value)
                continue
            try:
                found.append(f"ip:{ipaddress.ip_address(value)}")
                continue
            except ValueError:
                pass
            if _SHA256.fullmatch(value):
                found.append(f"file:{value}")
            elif _DOMAIN.fullmatch(value) and "@" not in value:
                found.append(f"domain:{value}")
    return list(dict.fromkeys(found))


@dataclass(frozen=True)
class IndicatorEntry:
    """One indicator of the ``cti.<instance>`` attribute of an entity (AN-032's shape)."""

    entity_id: str
    stix_id: str
    state: str
    active: bool
    valid_until: datetime | None
    tlp: Tlp | None

    def active_at(self, now: datetime) -> bool:
        """Active as the last sync saw it, and not past ``validUntil`` now."""
        if not self.active or self.state != "active":
            return False
        return self.valid_until is None or self.valid_until > now


def _entries(entity: EntityFacts, attribute: str) -> list[IndicatorEntry]:
    """The indicator entries of ``entity``; an entry KNOTS cannot read is never sighted."""
    raw = entity.attributes.get(attribute)
    if not isinstance(raw, dict):
        return []
    listed = raw.get("indicators")
    if not isinstance(listed, list):
        return []
    found: list[IndicatorEntry] = []
    for item in listed:
        if not isinstance(item, dict):
            continue
        stix_id, state, until, tlp = (
            item.get("stixId"),
            item.get("state"),
            item.get("validUntil"),
            item.get("tlp"),
        )
        if not isinstance(stix_id, str) or not isinstance(state, str):
            continue
        try:
            valid_until = datetime.fromisoformat(until) if isinstance(until, str) else None
            level = Tlp(tlp) if isinstance(tlp, str) else None
        except ValueError:
            continue
        found.append(
            IndicatorEntry(
                entity_id=entity.id,
                stix_id=stix_id,
                state=state,
                active=item.get("active") is True,
                valid_until=valid_until,
                tlp=level,
            )
        )
    return found


@dataclass(frozen=True)
class Signal:
    refs: frozenset[str]
    observed_at: datetime
    received_at: datetime


@dataclass(frozen=True)
class IncidentFacts:
    subjects: tuple[EntityFacts, ...]
    neighbourhood: tuple[EntityFacts, ...]
    zones: tuple[EntityFacts, ...]
    signals: tuple[Signal, ...]

    def internal(self) -> frozenset[str]:
        """The values a sighting of this incident must never carry."""
        return internal_values(self.neighbourhood, self.zones)

    def indicator(self, instance_id: str, indicator_id: str) -> list[IndicatorEntry]:
        """The entries of ``indicator_id`` from ``instance_id`` on the incident's entities."""
        attribute = ATTRIBUTE_PREFIX + instance_id
        return [
            e for s in self.subjects for e in _entries(s, attribute) if e.stix_id == indicator_id
        ]

    def from_other_instance(self, instance_id: str, indicator_id: str) -> bool:
        """The indicator is on the incident, but received from another instance."""
        own = ATTRIBUTE_PREFIX + instance_id
        return any(
            e.stix_id == indicator_id
            for s in self.subjects
            for name in s.attributes
            if name.startswith(ATTRIBUTE_PREFIX) and name != own
            for e in _entries(s, name)
        )

    def evidence(self, entity_ids: Sequence[str]) -> Evidence:
        names: set[str] = set()
        for subject in self.subjects:
            if subject.id in entity_ids:
                names.add(subject.id.lower())
                names.update(a.lower() for a in subject.aliases)
        hits = [s for s in self.signals if any(r.lower() in names for r in s.refs)]
        if not hits:
            return Evidence()
        return Evidence(
            count=min(len(hits), 999_999_999),
            first_seen=min(s.observed_at for s in hits),
            last_seen=max(s.observed_at for s in hits),
            newest=max(s.received_at for s in hits),
        )


def _facts(row: db.Entity, aliases: dict[str, list[str]]) -> EntityFacts:
    attributes = _ATTRIBUTES.validate_python(row.attributes or {})
    return EntityFacts(
        id=row.id,
        kind=row.kind.value,
        display_name=row.display_name,
        attributes=attributes,
        aliases=tuple(sorted(aliases.get(row.id, []))),
    )


async def _aliases(session: AsyncSession, entity_ids: Sequence[str]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    if not entity_ids:
        return found
    rows = await session.execute(
        select(db.EntityAlias.alias, db.EntityAlias.entity_id).where(
            db.EntityAlias.entity_id.in_(list(entity_ids))
        )
    )
    for alias, entity_id in rows:
        found.setdefault(str(entity_id), []).append(str(alias))
    return found


async def incident_facts(
    session: AsyncSession, ticket_id: str, *, title: str, description_md: str
) -> IncidentFacts:
    """Read the incident's entities, their neighbourhood, the zones and its signals."""
    signal_rows = await session.execute(
        select(db.Signal.entity_refs, db.Signal.observed_at, db.Signal.received_at)
        .where(db.Signal.ticket_id == ticket_id)
        .order_by(db.Signal.observed_at)
        .limit(MAX_SIGNALS)
    )
    signals = tuple(
        Signal(frozenset(str(r) for r in refs if isinstance(r, str)), observed, received)
        for refs, observed, received in signal_rows
    )
    refs = await session.scalars(
        select(db.ActivityEntry.entity_ref).where(
            db.ActivityEntry.ticket_id == ticket_id, db.ActivityEntry.entity_ref.is_not(None)
        )
    )
    named = [
        *(r for s in signals for r in sorted(s.refs)),
        *(str(r) for r in refs if r is not None),
        *quoted_ids(title, description_md),
    ]
    named = list(dict.fromkeys(named))[:MAX_SUBJECTS]
    resolved: dict[str, str] = {}
    if named:
        lowered = sorted({n.lower() for n in named})
        rows = await session.execute(
            select(db.EntityAlias.alias, db.EntityAlias.entity_id).where(
                db.EntityAlias.alias.in_(lowered)
            )
        )
        resolved = {str(a): str(e) for a, e in rows}
    subject_ids = list(dict.fromkeys(resolved.get(n.lower(), n) for n in named))
    subject_rows = (
        list(await session.scalars(select(db.Entity).where(db.Entity.id.in_(subject_ids))))
        if subject_ids
        else []
    )
    known = [r.id for r in subject_rows]
    neighbour_ids: list[str] = []
    if known:
        edges = await session.execute(
            select(db.Edge.from_id, db.Edge.to_id)
            .where(or_(db.Edge.from_id.in_(known), db.Edge.to_id.in_(known)))
            .limit(MAX_NEIGHBOURS)
        )
        neighbour_ids = [str(x) for pair in edges for x in pair if str(x) not in known]
    neighbour_rows = (
        list(
            await session.scalars(
                select(db.Entity).where(db.Entity.id.in_(list(dict.fromkeys(neighbour_ids))))
            )
        )
        if neighbour_ids
        else []
    )
    zone_rows = list(
        await session.scalars(
            select(db.Entity).where(db.Entity.kind == EntityKind.ZONE).limit(MAX_NEIGHBOURS)
        )
    )
    every = [*subject_rows, *neighbour_rows]
    aliases = await _aliases(session, [r.id for r in every])
    subjects = tuple(_facts(r, aliases) for r in subject_rows)
    return IncidentFacts(
        subjects=subjects,
        neighbourhood=(*subjects, *(_facts(r, aliases) for r in neighbour_rows)),
        zones=tuple(_facts(r, {}) for r in zone_rows),
        signals=signals,
    )


__all__ = [
    "ATTRIBUTE_PREFIX",
    "IncidentFacts",
    "IndicatorEntry",
    "Signal",
    "incident_facts",
    "quoted_ids",
]
