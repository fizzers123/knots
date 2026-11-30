"""Threat advisories: the applicability check against the inventory, and child work items.

The check reads the CMDB copy (``services``, ``service_instances``) and the hosts of the
entity graph (``device`` entities, ``serviceInstanceId``, ``has_vulnerability`` edges)
directly, with the caller's entity visibility, and stores the result in
``advisory_applicability`` (row level security like its ticket). Matching rules are in
``matching.py``. Without any synced service the inventory is unknown and the result is
``unknown``: nothing is concluded (NFR-12).

The check does not move the advisory: the analyst decides ``applicable`` or
``not_applicable`` with ``transitionTicket``. Children (threat hunts and vulnerabilities)
are created only from an advisory in ``applicable``.
"""

from datetime import datetime

from pydantic import JsonValue
from sqlalchemy import ColumnElement, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.advisories import matching
from vibesoar_api.advisories.source import SOFTWARE_NOT_READ, software_not_read, source_of
from vibesoar_api.authz import authorize
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import events, mutations
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.enums import EdgeKind, EntityKind, ErrorCode, TicketType
from vibesoar_contracts.ids import ticket_type_for_id
from vibesoar_contracts.inventory import HOST_SERVICE_INSTANCE_ATTRIBUTE
from vibesoar_contracts.ticket_details import (
    AdvisoryApplicability,
    AdvisoryChildrenCreate,
    ApplicabilityStatus,
)
from vibesoar_contracts.tickets import TicketCreate
from vibesoar_db.models import AdvisoryApplicabilityRow, Edge, Entity
from vibesoar_db.models import Service as ServiceRow
from vibesoar_db.models import ServiceInstance as InstanceRow
from vibesoar_policy import Action, TicketView, ticket_view
from vibesoar_policy.classification import clearance

CHECKED = "threat_advisory.checked"
APPLICABLE = "applicable"
CLOSED = "closed"
VULNERABILITY_PREFIX = f"{EntityKind.VULNERABILITY.value}:"


def _conflict(message: str, reason: str, **details: JsonValue) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason, **details})


async def load_advisory(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    *,
    for_update: bool = False,
) -> LoadedTicket:
    """The advisory, or 404 (no advisory, hidden, requester view only, masked only)."""
    if ticket_type_for_id(ticket_id) is not TicketType.THREAT_ADVISORY:
        raise tickets.not_found()
    ticket = await tickets.require_readable(
        session, principal, ticket_id, now, for_update=for_update, unmasked=True
    )
    if ticket_view(principal, ticket.resource) is not TicketView.FULL:
        raise tickets.not_found()
    return ticket


def to_contract(row: AdvisoryApplicabilityRow) -> AdvisoryApplicability:
    return AdvisoryApplicability(
        ticket_id=row.ticket_id,
        status=row.status,
        checked_at=row.checked_at,
        criteria=list(row.criteria),
        matched_service_ids=list(row.matched_service_ids),
        matched_host_ids=list(row.matched_host_ids),
        message=row.message,
    )


async def _stored(
    session: AsyncSession, ticket_id: str, *, for_update: bool = False
) -> AdvisoryApplicabilityRow | None:
    stmt = (
        select(AdvisoryApplicabilityRow)
        .where(AdvisoryApplicabilityRow.ticket_id == ticket_id)
        .execution_options(populate_existing=True)
    )
    if for_update:
        stmt = stmt.with_for_update()
    return await session.scalar(stmt)


async def get(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    visible: ColumnElement[bool],
) -> tuple[LoadedTicket, AdvisoryApplicability]:
    """The last check, with only the hosts the reader may see."""
    ticket = await load_advisory(session, principal, ticket_id, now)
    row = await _stored(session, ticket_id)
    if row is None or (row.status is ApplicabilityStatus.UNKNOWN and not row.criteria):
        raise ApiError(404, ErrorCode.NOT_FOUND, "The advisory has not been checked yet")
    result = to_contract(row)
    hosts = list(result.matched_host_ids)
    if hosts:
        shown = set(await session.scalars(select(Entity.id).where(Entity.id.in_(hosts), visible)))
        kept = [h for h in hosts if h in shown]
        if len(kept) != len(hosts):
            if not kept and not result.matched_service_ids:
                result = result.model_copy(
                    update={
                        "status": ApplicabilityStatus.UNKNOWN,
                        "matched_host_ids": [],
                        "message": "The matches are above your clearance.",
                    }
                )
            else:
                result = result.model_copy(update={"matched_host_ids": kept})
    source = await source_of(session, ticket.row, clearance(principal))
    if source is not None:
        result = result.model_copy(update={"source": source})
    return ticket, result


async def _criteria(
    session: AsyncSession, ticket: LoadedTicket
) -> tuple[list[matching.Criterion], list[str]]:
    """Stored criteria, else those in the advisory's text. Returns (criteria, ignored)."""
    row = await _stored(session, ticket.row.id, for_update=True)
    if row is not None and row.criteria:
        parsed: list[matching.Criterion] = []
        ignored: list[str] = []
        for text in row.criteria:
            criterion = matching.parse(text)
            if criterion is None:
                ignored.append(text)
            elif criterion not in parsed:
                parsed.append(criterion)
        return parsed, ignored
    return matching.extract(ticket.row.title, ticket.row.description_md), []


async def _hosts(session: AsyncSession, visible: ColumnElement[bool]) -> list[matching.Host]:
    instances = dict((await session.execute(select(InstanceRow.id, InstanceRow.service_id))).all())
    rows = await session.execute(
        select(Entity.id, Entity.attributes).where(Entity.kind == EntityKind.DEVICE, visible)
    )
    devices = {entity_id: attributes for entity_id, attributes in rows}
    vulns: dict[str, set[str]] = {}
    if devices:
        edges = await session.execute(
            select(Edge.from_id, Edge.to_id).where(
                Edge.kind == EdgeKind.HAS_VULNERABILITY,
                Edge.from_id.in_(list(devices)),
                Edge.to_id.startswith(VULNERABILITY_PREFIX),
            )
        )
        for host_id, vuln_id in edges:
            vulns.setdefault(host_id, set()).add(vuln_id.split(":", 1)[1].upper())
    hosts: list[matching.Host] = []
    for entity_id, attributes in devices.items():
        instance = attributes.get(HOST_SERVICE_INSTANCE_ATTRIBUTE)
        service_id = instances.get(instance) if isinstance(instance, str) else None
        hosts.append(
            matching.Host(
                id=entity_id,
                attributes=attributes,
                service_id=service_id,
                vulnerabilities=frozenset(vulns.get(entity_id, set())),
            )
        )
    return hosts


async def _services(session: AsyncSession) -> list[matching.ServiceFacts]:
    service_ids = list(await session.scalars(select(ServiceRow.id)))
    entity_ids = {f"{EntityKind.SERVICE.value}:{s.lower()}": s for s in service_ids}
    tagged: dict[str, frozenset[str]] = {}
    if entity_ids:
        rows = await session.execute(
            select(Entity.id, Entity.attributes).where(Entity.id.in_(list(entity_ids)))
        )
        for entity_id, attributes in rows:
            tagged[entity_ids[entity_id]] = frozenset(matching.tags(attributes))
    return [matching.ServiceFacts(id=s, tags=tagged.get(s, frozenset())) for s in service_ids]


def _message(result: matching.Result, ignored: list[str]) -> str:
    parts = [
        f"{len(result.host_ids)} hosts and {len(result.service_ids)} services match."
        if result.host_ids or result.service_ids
        else "No host or service matches."
    ]
    if result.truncated:
        parts.append("The list is cut to the first matches.")
    if ignored:
        parts.append(f"{len(ignored)} stored criteria were not understood and were ignored.")
    return " ".join(parts)[:500]


async def check(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    visible: ColumnElement[bool],
) -> AdvisoryApplicability:
    ticket = await load_advisory(session, principal, ticket_id, now, for_update=True)
    authorize(principal, Action.TICKET_UPDATE, ticket.resource)
    if ticket.row.state == CLOSED:
        raise _conflict("The advisory is closed", "advisory_closed", state=ticket.row.state)
    criteria, ignored = await _criteria(session, ticket)
    if not criteria:
        raise _conflict(
            "The advisory names no criteria (CVE, service:, tag: or product:)", "no_criteria"
        )

    services = await _services(session)
    if not services:
        status = ApplicabilityStatus.UNKNOWN
        result = matching.Result()
        message = "The inventory has not been synced; nothing is concluded."
    else:
        result = matching.match(criteria, await _hosts(session, visible), services)
        matched = bool(result.host_ids or result.service_ids)
        status = ApplicabilityStatus.APPLICABLE if matched else ApplicabilityStatus.NOT_APPLICABLE
        message = _message(result, ignored)
    named_product = any(c.kind is matching.Kind.PRODUCT for c in criteria)
    if not named_product and await software_not_read(session, ticket.row):
        message = f"{message} {SOFTWARE_NOT_READ}"[:500]

    applicability = AdvisoryApplicability(
        ticket_id=ticket_id,
        status=status,
        checked_at=now,
        criteria=[c.text for c in criteria],
        matched_service_ids=result.service_ids,
        matched_host_ids=result.host_ids,
        message=message,
    )
    values = {
        "status": applicability.status,
        "checked_at": applicability.checked_at,
        "criteria": list(applicability.criteria),
        "matched_service_ids": list(applicability.matched_service_ids),
        "matched_host_ids": list(applicability.matched_host_ids),
        "message": applicability.message,
    }
    await session.execute(
        insert(AdvisoryApplicabilityRow)
        .values(ticket_id=ticket_id, **values)
        .on_conflict_do_update(index_elements=["ticket_id"], set_=values)
    )
    ticket.row.updated_at = now
    payload: dict[str, JsonValue] = {
        "verb": "checked the advisory against the inventory:",
        "object": status.value.replace("_", " "),
        "status": status.value,
        "criteria": list(applicability.criteria),
        "hostCount": len(result.host_ids),
        "serviceCount": len(result.service_ids),
    }
    events.emit_ticket_event(session, CHECKED, ticket_id, principal.user_id, payload)
    await session.flush()
    source = await source_of(session, ticket.row, clearance(principal))
    return applicability if source is None else applicability.model_copy(update={"source": source})


async def create_children(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    body: AdvisoryChildrenCreate,
    now: datetime,
) -> list[str]:
    """Create the hunts and vulnerabilities as children; one ``ticket.created`` each."""
    advisory = await load_advisory(session, principal, ticket_id, now, for_update=True)
    authorize(principal, Action.TICKET_UPDATE, advisory.resource)
    if advisory.row.state != APPLICABLE:
        raise _conflict(
            "Children are created from an applicable advisory",
            "advisory_not_applicable",
            state=advisory.row.state,
        )
    wanted = sorted({s for item in body.items for s in item.service_ids})
    if wanted:
        known = await session.scalar(
            select(func.count()).select_from(ServiceRow).where(ServiceRow.id.in_(wanted))
        )
        if known != len(wanted):
            raise ApiError(
                422,
                ErrorCode.VALIDATION_FAILED,
                "Unknown service",
                {"field": "items.serviceIds"},
            )

    created: list[str] = []
    for item in body.items:
        child_id = await mutations.create(
            session,
            principal,
            TicketCreate(
                type=item.type,
                title=item.title,
                description_md=f"From advisory {ticket_id}.",
                priority=item.priority,
                classification=advisory.row.classification,
                assignment_group_id=item.assignment_group_id,
                due_at=item.due_at,
                service_ids=list(item.service_ids),
            ),
            now,
            parent=advisory,
        )
        created.append(child_id)
    await session.flush()
    return created
