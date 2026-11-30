"""Inventory reads: services, the host context and the affected hosts of a ticket.

Everything comes from the synced copy in the database (``services``,
``service_instances``, the entity graph), never from the CMDB itself. The API therefore
keeps answering during a CMDB outage: the worker's sync stops advancing ``synced_at``, and
an answer older than ``stale_after`` is ``degraded`` with the last synced data and its age
(NFR-12, ADR 0013). No synced inventory at all is ``unavailable``. A host the CMDB does not
list is "not in inventory": a gap to fix, not an error.
"""

import base64
import binascii
import ipaddress
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.common import Page
from vibesoar_contracts.enums import (
    ContextSectionKind,
    ContextStatus,
    EdgeKind,
    EntityKind,
    ErrorCode,
)
from vibesoar_contracts.inventory import (
    HOST_SERVICE_INSTANCE_ATTRIBUTE,
    HostContext,
    Service,
    ServiceDetail,
    ServiceInstance,
    ServiceOwner,
    ServiceQuery,
)
from vibesoar_db import models as db

CONNECTOR_ID = "servicenow-cmdb"
MAX_HOSTS = 200
MAX_SERVICES = 50
MAX_REFS = 200
"""Bounds of ``TicketServices`` (contract) and of the references looked at."""

NOT_SYNCED = "The inventory has not been synced from the CMDB yet."
NOT_IN_INVENTORY = "Not in inventory: the CMDB does not list this host."

_INSTANCE_ID = re.compile(r"^AT-[0-9]{4}$")
_EXPLICIT_DEVICE = re.compile(r"\bdevice:[^\s/,;()\[\]<>\"'`]{1,250}")
_HOST = re.compile(r"\b[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+\b")


@dataclass(frozen=True)
class Freshness:
    now: datetime
    stale_after: timedelta
    last_sync: datetime | None
    """The newest ``synced_at`` of any service: when the CMDB last answered."""

    @property
    def synced(self) -> bool:
        return self.last_sync is not None

    def stale(self, synced_at: datetime | None) -> bool:
        return synced_at is None or self.now - synced_at > self.stale_after


async def freshness(session: AsyncSession, now: datetime, stale_after: timedelta) -> Freshness:
    last = await session.scalar(select(func.max(db.Service.synced_at)))
    return Freshness(now, stale_after, last)


def _stale_message(synced_at: datetime | None) -> str:
    when = synced_at.isoformat(timespec="minutes") if synced_at is not None else "never"
    return f"CMDB not synced since {when}; showing the last synced data."


def to_service(row: db.Service) -> Service:
    return Service(
        id=row.id,
        entity_id=f"service:{row.id.lower()}",
        name=row.name,
        description=row.description,
        criticality=row.criticality,
        data_classification=row.data_classification,
        owner_id=row.owner_id,
        business_unit=row.business_unit,
    )


def to_instance(row: db.ServiceInstance) -> ServiceInstance:
    return ServiceInstance(
        id=row.id,
        entity_id=f"service_instance:{row.id.lower()}",
        service_id=row.service_id,
        environment=row.environment,
        name=row.name,
    )


async def _owners(session: AsyncSession, owner_ids: Iterable[str]) -> dict[str, ServiceOwner]:
    ids = sorted(set(owner_ids))
    if not ids:
        return {}
    rows = await session.execute(
        select(db.User.id, db.User.display_name).where(db.User.id.in_(ids))
    )
    names: dict[str, str] = {user_id: name for user_id, name in rows}
    return {i: ServiceOwner(id=i, display_name=names.get(i) or i) for i in ids}


def _encode_cursor(service_id: str) -> str:
    return base64.urlsafe_b64encode(service_id.encode()).decode().rstrip("=")


def _decode_cursor(cursor: str | None) -> str | None:
    if cursor is None:
        return None
    try:
        value = base64.urlsafe_b64decode((cursor + "=" * (-len(cursor) % 4)).encode()).decode()
    except (ValueError, binascii.Error):
        value = ""
    if not re.fullmatch(r"AA-[0-9]{4}", value):
        raise ApiError(422, ErrorCode.VALIDATION_FAILED, "Invalid cursor", {"field": "cursor"})
    return value


async def list_services(session: AsyncSession, query: ServiceQuery) -> Page[Service]:
    conditions: list[ColumnElement[bool]] = []
    if query.q is not None:
        pattern = "%" + query.q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        conditions.append(
            or_(
                db.Service.name.ilike(pattern, escape="\\"),
                db.Service.id.ilike(pattern, escape="\\"),
            )
        )
    if query.criticality:
        conditions.append(db.Service.criticality.in_(query.criticality))
    if query.owner_id is not None:
        conditions.append(db.Service.owner_id == query.owner_id)
    total = await session.scalar(select(func.count()).select_from(db.Service).where(*conditions))
    after = _decode_cursor(query.cursor)
    stmt = select(db.Service).where(*conditions)
    if after is not None:
        stmt = stmt.where(db.Service.id > after)
    rows = list(await session.scalars(stmt.order_by(db.Service.id).limit(query.limit + 1)))
    more = len(rows) > query.limit
    rows = rows[: query.limit]
    return Page[Service](
        items=[to_service(r) for r in rows],
        next_cursor=_encode_cursor(rows[-1].id) if more and rows else None,
        total=total,
    )


async def get_service(session: AsyncSession, service_id: str) -> ServiceDetail | None:
    row = await session.get(db.Service, service_id)
    if row is None:
        return None
    instances = await session.scalars(
        select(db.ServiceInstance)
        .where(db.ServiceInstance.service_id == service_id)
        .order_by(db.ServiceInstance.id)
        .limit(50)
    )
    owner = (await _owners(session, [row.owner_id]))[row.owner_id]
    return ServiceDetail(
        service=to_service(row), owner=owner, instances=[to_instance(i) for i in instances]
    )


def _instance_id(entity: db.Entity) -> str | None:
    value = entity.attributes.get(HOST_SERVICE_INSTANCE_ATTRIBUTE)
    return value if isinstance(value, str) and _INSTANCE_ID.match(value) else None


async def host_contexts(
    session: AsyncSession, hosts: Sequence[db.Entity], fresh: Freshness
) -> list[HostContext]:
    """The context of each host, in order. Hosts must be visible ``device`` entities."""
    instance_ids = {i for h in hosts if (i := _instance_id(h)) is not None}
    instances = {
        r.id: r
        for r in await session.scalars(
            select(db.ServiceInstance).where(db.ServiceInstance.id.in_(sorted(instance_ids)))
        )
    }
    services = {
        r.id: r
        for r in await session.scalars(
            select(db.Service).where(
                db.Service.id.in_(sorted({i.service_id for i in instances.values()}))
            )
        )
    }
    owners = await _owners(session, (s.owner_id for s in services.values()))
    return [_host_context(h, instances, services, owners, fresh) for h in hosts]


def _host_context(
    host: db.Entity,
    instances: dict[str, db.ServiceInstance],
    services: dict[str, db.Service],
    owners: dict[str, ServiceOwner],
    fresh: Freshness,
) -> HostContext:
    base = HostContext(
        host_entity_id=host.id,
        host_name=host.display_name,
        status=ContextStatus.UNAVAILABLE,
        source=CONNECTOR_ID,
        message=NOT_SYNCED,
    )
    if not fresh.synced:
        return base
    instance_id = _instance_id(host)
    if instance_id is None:
        stale = fresh.stale(fresh.last_sync)
        return base.model_copy(
            update={
                "status": ContextStatus.DEGRADED if stale else ContextStatus.OK,
                "fetched_at": fresh.last_sync,
                "message": NOT_IN_INVENTORY
                + (" " + _stale_message(fresh.last_sync) if stale else ""),
            }
        )
    instance = instances.get(instance_id)
    service = services.get(instance.service_id) if instance is not None else None
    if instance is None or service is None:
        return base.model_copy(
            update={
                "status": ContextStatus.DEGRADED,
                "fetched_at": fresh.last_sync,
                "message": f"Service instance {instance_id} is not in the synced inventory.",
            }
        )
    synced_at = instance.synced_at
    stale = fresh.stale(synced_at)
    return HostContext(
        host_entity_id=host.id,
        host_name=host.display_name,
        status=ContextStatus.DEGRADED if stale else ContextStatus.OK,
        source=CONNECTOR_ID,
        fetched_at=synced_at,
        message=_stale_message(synced_at) if stale else None,
        service_instance=to_instance(instance),
        service=to_service(service),
        owner=owners[service.owner_id],
    )


async def resolve_host(
    session: AsyncSession, entity_id: str, visible: ColumnElement[bool]
) -> db.Entity | None:
    """The visible ``device`` entity for an id or alias, else ``None``."""
    key = entity_id.lower()
    canonical = await session.scalar(
        select(db.EntityAlias.entity_id).where(db.EntityAlias.alias == key)
    )
    return await session.scalar(
        select(db.Entity).where(
            db.Entity.id == (canonical or key), db.Entity.kind == EntityKind.DEVICE, visible
        )
    )


def _text_candidates(*texts: str) -> list[str]:
    """``device:`` ids and host names written in a ticket's title or description."""
    found: dict[str, None] = {}
    for value in texts:
        for match in _EXPLICIT_DEVICE.finditer(value):
            found[match.group(0).rstrip(".:").lower()] = None
        for match in _HOST.finditer(_EXPLICIT_DEVICE.sub(" ", value)):
            found[f"device:{match.group(0).lower()}"] = None
    return list(found)


def _str_list(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _rule_host_ips(rule: db.Entity) -> list[str]:
    """Single-host addresses (``/32``, ``/128``) a firewall rule names as source or
    destination: the hosts it is about. Networks are not expanded into their hosts."""
    policy = rule.attributes.get("policy")
    if not isinstance(policy, dict):
        return []
    ips: list[str] = []
    for key in ("sourceAddresses", "destinationAddresses"):
        addresses = policy.get(key)
        for address in addresses if isinstance(addresses, list) else []:
            network = address.get("network") if isinstance(address, dict) else None
            if not isinstance(network, str):
                continue
            try:
                parsed = ipaddress.ip_network(network, strict=False)
            except ValueError:
                continue
            if parsed.num_addresses == 1:
                ips.append(str(parsed.network_address))
    return ips


async def ticket_host_ids(session: AsyncSession, ticket: db.Ticket) -> list[str]:
    """Candidate device ids of a ticket, in order of discovery (not yet resolved).

    From the entity references of its activity, the devices of its endpoint context
    section, the host names in its title and description, and the graph around its
    references: hosts a firewall rule names (``/32``), hosts with a referenced
    vulnerability, hosts a referenced share, process or application runs on.
    """
    refs = [
        r
        for r in await session.scalars(
            select(db.ActivityEntry.entity_ref)
            .where(
                db.ActivityEntry.ticket_id == ticket.id, db.ActivityEntry.entity_ref.is_not(None)
            )
            .order_by(db.ActivityEntry.created_at)
            .limit(MAX_REFS)
        )
        if r is not None
    ]
    endpoint = await session.scalar(
        select(db.ContextSection.data).where(
            db.ContextSection.ticket_id == ticket.id,
            db.ContextSection.kind == ContextSectionKind.ENDPOINT,
        )
    )
    section_devices: list[str] = []
    devices = endpoint.get("devices") if endpoint is not None else None
    for item in devices if isinstance(devices, list) else []:
        device_id = item.get("deviceId") if isinstance(item, dict) else None
        if isinstance(device_id, str):
            section_devices.append(device_id.lower())

    candidates: list[str] = [
        *(r.lower() for r in refs if r.startswith("device:")),
        *section_devices,
        *_text_candidates(ticket.title, ticket.description_md),
    ]
    by_kind: dict[str, list[str]] = {}
    for ref in refs:
        by_kind.setdefault(ref.split(":", 1)[0], []).append(ref)

    rules = by_kind.get(EntityKind.FIREWALL_RULE.value, [])
    if rules:
        ips: list[str] = []
        for rule in await session.scalars(select(db.Entity).where(db.Entity.id.in_(rules))):
            ips.extend(_rule_host_ips(rule))
        if ips:
            candidates.extend(
                await session.scalars(
                    select(db.Entity.id)
                    .where(
                        db.Entity.kind == EntityKind.DEVICE,
                        or_(
                            db.Entity.attributes["ipAddress"].astext.in_(ips),
                            db.Entity.attributes["cmdb"]["ipAddress"].astext.in_(ips),
                        ),
                    )
                    .order_by(db.Entity.id)
                    .limit(MAX_HOSTS)
                )
            )
    vulnerabilities = by_kind.get(EntityKind.VULNERABILITY.value, [])
    if vulnerabilities:
        candidates.extend(
            await session.scalars(
                select(db.Edge.from_id)
                .where(
                    db.Edge.kind == EdgeKind.HAS_VULNERABILITY, db.Edge.to_id.in_(vulnerabilities)
                )
                .order_by(db.Edge.id)
                .limit(MAX_HOSTS)
            )
        )
    hosted = [
        *by_kind.get(EntityKind.SHARE.value, []),
        *by_kind.get(EntityKind.PROCESS.value, []),
        *by_kind.get(EntityKind.APPLICATION.value, []),
    ]
    if hosted:
        candidates.extend(
            await session.scalars(
                select(db.Edge.to_id)
                .where(
                    db.Edge.kind == EdgeKind.RUNS_ON,
                    db.Edge.from_id.in_(hosted),
                    db.Edge.to_id.like("device:%"),
                )
                .order_by(db.Edge.id)
                .limit(MAX_HOSTS)
            )
        )
    return list(dict.fromkeys(candidates))


async def visible_hosts(
    session: AsyncSession, candidates: Sequence[str], visible: ColumnElement[bool]
) -> list[db.Entity]:
    """Resolve candidates (ids or aliases) to visible ``device`` entities, in order."""
    if not candidates:
        return []
    result = await session.execute(
        select(db.EntityAlias.alias, db.EntityAlias.entity_id).where(
            db.EntityAlias.alias.in_(list(candidates))
        )
    )
    aliases: dict[str, str] = {alias: entity_id for alias, entity_id in result}
    canonical = list(dict.fromkeys(aliases.get(c, c) for c in candidates))
    rows = {
        r.id: r
        for r in await session.scalars(
            select(db.Entity).where(
                db.Entity.id.in_(canonical), db.Entity.kind == EntityKind.DEVICE, visible
            )
        )
    }
    return [rows[c] for c in canonical if c in rows][:MAX_HOSTS]


async def ticket_service_rows(session: AsyncSession, ticket_id: str) -> list[db.Service]:
    """Services recorded on the ticket (``ticket_services``), by id."""
    return list(
        await session.scalars(
            select(db.Service)
            .join(db.TicketService, db.TicketService.service_id == db.Service.id)
            .where(db.TicketService.ticket_id == ticket_id)
            .order_by(db.Service.id)
            .limit(MAX_SERVICES)
        )
    )


def overall_status(fresh: Freshness, hosts: Sequence[HostContext]) -> ContextStatus:
    if not fresh.synced:
        return ContextStatus.UNAVAILABLE
    if fresh.stale(fresh.last_sync) or any(h.status is not ContextStatus.OK for h in hosts):
        return ContextStatus.DEGRADED
    return ContextStatus.OK


def merge_services(hosts: Sequence[HostContext], recorded: Sequence[db.Service]) -> list[Service]:
    found: dict[str, Service] = {}
    for host in hosts:
        if host.service is not None:
            found.setdefault(host.service.id, host.service)
    for row in recorded:
        found.setdefault(row.id, to_service(row))
    return list(found.values())[:MAX_SERVICES]
