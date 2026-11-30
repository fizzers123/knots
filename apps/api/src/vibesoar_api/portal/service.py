"""Staff portal: create security reports, access and firewall requests; the requester view.

Every creation, in one transaction: check ``portal.create``, validate every catalog
choice (``422`` with ``details.field``), clean the free text, insert the work item with
the routing's team, priority and ``internal`` classification, store the portal record,
emit exactly one ``ticket.created`` event (one activity entry, one audit record).
Titles and free text never enter the outbox.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import ColumnElement, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.activity.notes import short_name
from vibesoar_api.authz import authorize
from vibesoar_api.identity import decisions
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.portal import catalog, records, routing
from vibesoar_api.portal.intake import ReportedMail, SignalIntake, concerns_mail
from vibesoar_api.portal.refusals import refuse
from vibesoar_api.portal.text import escape, free_text, quote
from vibesoar_api.tickets import events, sla
from vibesoar_api.tickets import service as tickets_service
from vibesoar_api.tickets.approval_steps import TicketSteps, ticket_steps
from vibesoar_api.tickets.mutations import ensure_caller, refuse_system_team
from vibesoar_api.tickets.pagination import decode_cursor, encode_cursor
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.approvals import DECIDED_STEP
from vibesoar_contracts.decisions import SIMPLE_NAMES
from vibesoar_contracts.enums import (
    ApprovalSubjectType,
    Capability,
    Classification,
    EntityKind,
    ErrorCode,
    Priority,
    RiskClass,
    SortOrder,
    TicketSort,
    TicketStatusFilter,
    TicketType,
)
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.ids import TICKET_PREFIX, entity_kind_of
from vibesoar_contracts.inventory import HOST_SERVICE_INSTANCE_ATTRIBUTE, Environment
from vibesoar_contracts.portal import (
    PORT_SERVICES,
    AffectedItem,
    Entitlement,
    EntitlementQuery,
    FirewallObjectQuery,
    MyRequest,
    MyRequestMaskedField,
    MyRequestQuery,
    PortalAccessRequestCreate,
    PortalFirewallRequestCreate,
    SecurityReportCategory,
    SecurityReportCreate,
    SodConflict,
)
from vibesoar_contracts.portal import FirewallObject as PortalFirewallObject
from vibesoar_contracts.tickets import SlaTarget, TicketMaskedField
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import Entity, ticket_number_seq
from vibesoar_db.models import Service as ServiceRow
from vibesoar_db.models import ServiceInstance as InstanceRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketSlaClock as ClockRow
from vibesoar_policy import (
    CID_MASK,
    Action,
    Resource,
    ResourceKind,
    TicketView,
    clearance,
    mask_fields,
)
from vibesoar_policy.classification import rank
from vibesoar_policy.masking import masks_dates

SOURCE = "portal"
VIA = {"via": SOURCE, "viaLabel": "Staff portal"}
CLOCK_SKEW = timedelta(minutes=5)
MAX_REPORT_AGE = timedelta(days=365)
MAX_START_AHEAD = timedelta(days=180)
MAX_START_BEHIND = timedelta(days=1)
MAX_ACCESS_PERIOD = timedelta(days=730)
MAX_PRIVILEGED_PERIOD = timedelta(days=365)
MAX_TEMPORARY_RULE = timedelta(days=365)
SCAN_BATCH = 100
PRIVILEGED = frozenset({RiskClass.HIGH, RiskClass.CRITICAL})

CATEGORY_LABELS: dict[SecurityReportCategory, str] = {
    SecurityReportCategory.PHISHING_MAIL: "Phishing mail",
    SecurityReportCategory.SUSPICIOUS_CALL: "Suspicious call",
    SecurityReportCategory.MALWARE: "Malware",
    SecurityReportCategory.LOST_DEVICE: "Lost device",
    SecurityReportCategory.LOST_BADGE: "Lost badge",
    SecurityReportCategory.ACCOUNT_COMPROMISE: "Account compromise",
    SecurityReportCategory.DATA_LEAK: "Data leak",
    SecurityReportCategory.OTHER: "Security issue",
}
AFFECTED_LABELS: dict[AffectedItem, str] = {
    AffectedItem.MY_MAIL: "my mail",
    AffectedItem.MY_LAPTOP: "my laptop",
    AffectedItem.MY_PHONE: "my phone",
    AffectedItem.MY_ACCOUNT: "my account",
    AffectedItem.CLIENT_DATA: "client data",
    AffectedItem.PAYMENTS: "payments",
    AffectedItem.SHARED_DRIVE: "a shared drive",
    AffectedItem.BUILDING_ACCESS: "building access",
    AffectedItem.NOTHING_KNOWN: "nothing known",
}


def invalid(field: str, reason: str, message: str) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, message, {"field": field, "reason": reason})


def not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Not found")


def _day(at: datetime) -> str:
    return at.strftime("%Y-%m-%d")


def _minute(at: datetime) -> str:
    return at.strftime("%Y-%m-%d %H:%M UTC")


async def _sla_policy(
    session: AsyncSession, ticket_type: TicketType, priority: Priority
) -> tuple[str, list[SlaTarget]] | None:
    """The policy for ``priority`` of the type, as the ticketing core picks it."""
    return await sla.select_policy(session, ticket_type, priority)


def _check_create(
    principal: Principal, ticket_type: TicketType, group_id: str, requested_for: str | None
) -> None:
    """The portal routes by data; the canary team is never a target (LR-5)."""
    refuse_system_team(group_id)
    authorize(
        principal,
        Action.PORTAL_CREATE,
        Resource(
            kind=ResourceKind.TICKET,
            ticket_type=ticket_type,
            state=workflow_for(ticket_type).initial_state,
            classification=routing.CLASSIFICATION,
            assignment_group_id=group_id,
            requester_id=principal.user_id,
            creator_id=principal.user_id,
            requested_for_id=requested_for,
        ),
    )


async def _insert(
    session: AsyncSession,
    principal: Principal,
    *,
    ticket_type: TicketType,
    title: str,
    description_md: str,
    priority: Priority,
    group_id: str,
    now: datetime,
    state: str | None = None,
    requested_for_id: str | None = None,
    payload: dict[str, JsonValue],
) -> str:
    """Insert the work item and emit its one ``ticket.created`` event."""
    workflow = workflow_for(ticket_type)
    initial = workflow.initial_state
    final_state = state or initial
    await ensure_caller(session, principal)
    policy = await _sla_policy(session, ticket_type, priority)
    number = await session.scalar(select(ticket_number_seq.next_value()))
    ticket_id = f"{TICKET_PREFIX[ticket_type]}-{number}"
    session.add(
        TicketRow(
            id=ticket_id,
            type=ticket_type,
            title=title[:300],
            description_md=description_md,
            state=final_state,
            priority=priority,
            classification=routing.CLASSIFICATION,
            cid_fields=[],
            assignment_group_id=group_id,
            assignee_id=None,
            requester_id=principal.user_id,
            created_by=principal.user_id,
            parent_id=None,
            sla_policy_id=None if policy is None else policy[0],
            created_at=now,
            source=SOURCE,
            requested_for_id=requested_for_id,
        )
    )
    await session.flush()
    met: list[str] = []
    if policy is not None:
        for clock in sla.plan(now, policy[1]):
            stopped = final_state != initial and sla.stops_clock(clock.name, final_state, initial)
            session.add(
                ClockRow(
                    ticket_id=ticket_id,
                    name=clock.name,
                    due_at=clock.due_at,
                    met_at=now if stopped else None,
                )
            )
            if stopped:
                met.append(clock.name)
    body: dict[str, JsonValue] = {
        "type": ticket_type.value,
        "state": final_state,
        "priority": priority.value,
        "classification": routing.CLASSIFICATION.value,
        "assignmentGroupId": group_id,
        "assigneeId": None,
        "parentId": None,
        "slaPolicyId": None if policy is None else policy[0],
        "source": SOURCE,
        **VIA,
        **payload,
    }
    if final_state != initial:
        body |= {"fromState": initial, "toState": final_state, "slaMet": list(sorted(met))}
    events.emit_ticket_event(session, events.CREATED, ticket_id, principal.user_id, body)
    await session.flush()
    return ticket_id


def _requester_name(principal: Principal) -> str:
    return short_name(principal.display_name or principal.user_id)


async def create_security_report(
    session: AsyncSession,
    principal: Principal,
    body: SecurityReportCreate,
    now: datetime,
    intake: SignalIntake,
) -> str:
    group = routing.SOC_L1
    _check_create(principal, TicketType.SECURITY_REPORT, group, None)
    if body.occurred_at > now + CLOCK_SKEW:
        raise invalid("occurredAt", "in_future", "The time cannot be in the future")
    if body.occurred_at < now - MAX_REPORT_AGE:
        raise invalid("occurredAt", "too_old", "Report incidents of the last twelve months")
    text = free_text(body.description, "description")
    affected = tuple(body.affected)
    label = CATEGORY_LABELS[body.category]
    lines = [
        "**Security report from the staff portal**",
        "",
        f"- Category: {label}",
        f"- When: {_minute(body.occurred_at)}",
        "- Affected: " + ", ".join(AFFECTED_LABELS[a] for a in affected),
        "",
        "**Description by the reporter**",
        "",
        quote(text),
    ]
    mail = concerns_mail(body.category, affected)
    ticket_id = await _insert(
        session,
        principal,
        ticket_type=TicketType.SECURITY_REPORT,
        title=f"{label} reported by {_requester_name(principal)}",
        description_md="\n".join(lines),
        priority=routing.report_priority(body.category, affected),
        group_id=group,
        now=now,
        payload={
            "verb": "reported",
            "object": label.lower(),
            "category": body.category.value,
            "affected": [a.value for a in affected],
            "occurredAt": body.occurred_at.isoformat(),
            "mailSignal": mail,
        },
    )
    if mail:
        await intake(
            session,
            ReportedMail(
                ticket_id=ticket_id,
                reporter_id=principal.user_id,
                category=body.category,
                affected=affected,
                occurred_at=body.occurred_at,
                received_at=now,
            ),
        )
    return ticket_id


def _check_period(body: PortalAccessRequestCreate, risk: RiskClass, now: datetime) -> None:
    if body.starts_at < now - MAX_START_BEHIND:
        raise invalid("startsAt", "in_past", "The start cannot lie in the past")
    if body.starts_at > now + MAX_START_AHEAD:
        raise invalid("startsAt", "too_far_ahead", "Request at most 180 days ahead")
    if risk in PRIVILEGED:
        if body.ends_at is None:
            raise invalid("endsAt", "end_required", "This entitlement needs an end date")
        if body.ends_at - body.starts_at > MAX_PRIVILEGED_PERIOD:
            raise invalid("endsAt", "too_long", "At most one year for this entitlement")
    elif body.ends_at is not None and body.ends_at - body.starts_at > MAX_ACCESS_PERIOD:
        raise invalid("endsAt", "too_long", "At most two years; ask again afterwards")


ACCESS = "createAccessRequest"
FIREWALL = "createFirewallRequest"


async def create_access_request(
    session: AsyncSession, principal: Principal, body: PortalAccessRequestCreate, now: datetime
) -> str:
    """See the README. When the caller asks for someone else, nothing in the answer
    depends on what that person holds: a duplicate is created and flagged to IAM
    (``existingGrant``), and conflicts are only said to exist. The segregation of duties
    is assessed asynchronously by KNOTS Simple Identity Governance (``identity_sod``):
    the request is created with the assessment pending.

    The catalog check is the floor of the SoD warning; the assessment can only add. The
    description is part of the requester view, so it holds no approver names, holdings or
    conflicting entitlements. Approvers read the conflicts in the request (the catalog
    check, plus the assessment's once decided), the IAM team the assessment's note."""
    group = routing.IAM
    _check_create(principal, TicketType.ACCESS_REQUEST, group, body.for_user_id)
    resolved = (await catalog.resolve(session, [body.entitlement_id])).get(body.entitlement_id)
    if resolved is None:
        raise await refuse(
            session,
            principal,
            ACCESS,
            invalid("entitlementId", "not_in_catalog", "Choose an entitlement from the catalog"),
        )
    try:
        target = await routing.beneficiary(session, principal.user_id, body.for_user_id)
    except ApiError as error:
        raise await refuse(session, principal, ACCESS, error) from None
    risk = resolved.entry.risk_class
    _check_period(body, risk, now)
    justification = free_text(body.justification, "justification")
    await records.lock_grant(session, resolved.entry.id, target.id)
    existing = await records.holding(session, resolved.entry.id, target.id, now)
    if existing is not None and target.id == principal.user_id:
        raise await refuse(
            session,
            principal,
            ACCESS,
            invalid(
                "entitlementId",
                "already_requested",
                "You already hold or have requested this entitlement",
            ),
        )
    line_manager, owner = await routing.approvers(
        session, requester_id=principal.user_id, target=target, owner_id=resolved.owner_id
    )
    conflicts = await records.catalog_conflicts(
        session, resolved.entry.id, catalog.CONFLICTS.get(resolved.entry.id, ()), target.id, now
    )
    sod_context = await records.sod_context(session, resolved.entry, target.id, now)
    entitlement = resolved.entitlement
    period = (
        f"{_day(body.starts_at)} to {_day(body.ends_at)}"
        if body.ends_at is not None
        else f"from {_day(body.starts_at)} until revoked"
    )
    lines = [
        "**Access request from the staff portal**",
        "",
        f"- Entitlement: {escape(entitlement.name)} ({escape(entitlement.id)})",
        f"- For: {escape(target.display_name)} ({escape(target.id)})",
        f"- Period: {period}",
        f"- Risk: {risk.value}",
        "- Approvals: the line manager, then the entitlement's owner",
        "",
    ]
    if conflicts:
        lines += [
            "**Segregation of duties conflict.** Approvers: open the request in the portal "
            "to see the conflicting entitlements before you decide.",
            "",
        ]
    lines += [
        f"**Segregation of duties.** {SIMPLE_NAMES[Capability.IDENTITY]} checks this request. "
        "Approvers: open the request in the portal to see any conflict before you decide.",
        "",
        "**Justification**",
        "",
        quote(justification),
    ]
    ticket_id = await _insert(
        session,
        principal,
        ticket_type=TicketType.ACCESS_REQUEST,
        title=f"{entitlement.name} for {target.id}",
        description_md="\n".join(lines),
        priority=routing.access_priority(risk),
        group_id=group,
        now=now,
        state="waiting_for_approval",
        requested_for_id=target.id,
        payload={
            "verb": "requested",
            "object": "access from the catalog",
            "entitlementId": entitlement.id,
            "forUserId": target.id,
            "riskClass": risk.value,
            "stepAssignees": [line_manager, owner],
            "sodConflict": bool(conflicts),
            "sodConflictsWith": [c.conflicts_with for c in conflicts],
            "sodAssessment": "pending",
            "existingGrant": existing is not None,
        },
    )
    for step, assignee in enumerate((line_manager, owner), start=1):
        session.add(
            ApprovalRow(
                subject_type=ApprovalSubjectType.TICKET,
                subject_id=ticket_id,
                step=step,
                requested_by=principal.user_id,
                approver_group_id=group,
                assigned_to=assignee,
            )
        )
    await records.record_access(
        session,
        resolved=resolved,
        details=records.AccessDetails(
            ticket_id=ticket_id,
            entitlement_id=entitlement.id,
            for_user_id=target.id,
            requested_by=principal.user_id,
            starts_at=body.starts_at,
            ends_at=body.ends_at,
            sod_conflicts=conflicts,
            existing_grant=existing is not None,
        ),
        technical_owner_group_id=group,
        reason=justification,
        now=now,
    )
    await decisions.request(
        session,
        DecisionPoint.IDENTITY_SOD,
        ticket_id,
        sod_context,
        now=now,
        requested_by=principal.user_id,
    )
    return ticket_id


@dataclass(frozen=True)
class FirewallObject:
    display_name: str
    owner_id: str | None


async def _firewall_object(
    session: AsyncSession, principal: Principal, entity_id: str, environment: Environment
) -> FirewallObject | None:
    """A zone, service instance or CMDB host the caller may name, else ``None``.

    Unknown objects, objects above the caller's clearance (the entity's classification
    and its service's data classification), non-CMDB devices and objects in another
    environment are all ``None``: the caller learns nothing about which it was. A device
    counts only as a host of the CMDB (it names its service instance).
    """
    allowed = rank(clearance(principal))
    kind = entity_kind_of(entity_id)
    entity = await session.scalar(select(Entity).where(Entity.id == entity_id))
    if entity is not None:
        raw = entity.attributes.get("classification", Classification.INTERNAL.value)
        known = {c.value for c in Classification}
        if raw not in known or rank(Classification(str(raw))) > allowed:
            return None
        if entity.kind.value != kind:
            return None
    instance_id: str | None = None
    if kind == EntityKind.SERVICE_INSTANCE.value:
        instance_id = entity_id.split(":", 1)[1]
    elif kind == EntityKind.DEVICE.value:
        raw_instance = (
            None if entity is None else entity.attributes.get(HOST_SERVICE_INSTANCE_ATTRIBUTE)
        )
        if not isinstance(raw_instance, str):
            return None
        instance_id = raw_instance
    elif entity is None:
        return None
    if instance_id is None:
        assert entity is not None  # noqa: S101 - zones exist as entities (checked above)
        return FirewallObject(entity.display_name, None)
    instance = await session.scalar(
        select(InstanceRow).where(InstanceRow.id == instance_id.upper())
    )
    if instance is None or instance.environment != environment:
        return None
    service = await session.scalar(select(ServiceRow).where(ServiceRow.id == instance.service_id))
    if service is None or rank(service.data_classification) > allowed:
        return None
    name = entity.display_name if entity is not None else instance.name
    return FirewallObject(name, service.owner_id)


def _internal(entity: Entity | None) -> bool:
    raw = (
        Classification.INTERNAL.value
        if entity is None
        else entity.attributes.get("classification", Classification.INTERNAL.value)
    )
    return raw == Classification.INTERNAL.value


async def list_firewall_objects(
    session: AsyncSession, principal: Principal, query: FirewallObjectQuery
) -> tuple[list[PortalFirewallObject], str | None]:
    """The pickers of the portal's firewall request: zones, and the service instances of
    the chosen environment whose service holds internal data only. Never hosts, and
    nothing confidential or ``cid``, whatever the caller's clearance: the catalog is the
    same for every employee (the request itself is still checked by ``_firewall_object``).
    """
    check_catalog_access(principal)
    wanted = query.kind
    items: list[PortalFirewallObject] = []
    if wanted in (None, EntityKind.ZONE):
        zones = await session.scalars(select(Entity).where(Entity.kind == EntityKind.ZONE))
        items.extend(
            PortalFirewallObject(id=z.id, kind=EntityKind.ZONE, name=z.display_name[:200])
            for z in zones
            if _internal(z)
        )
    if wanted in (None, EntityKind.SERVICE_INSTANCE):
        rows = await session.execute(
            select(InstanceRow, ServiceRow)
            .join(ServiceRow, ServiceRow.id == InstanceRow.service_id)
            .where(
                InstanceRow.environment == query.environment,
                ServiceRow.data_classification == Classification.INTERNAL,
            )
        )
        pairs = [(instance, service) for instance, service in rows]
        entity_ids = [f"{EntityKind.SERVICE_INSTANCE.value}:{i.id.lower()}" for i, _ in pairs]
        entities = {
            e.id: e for e in await session.scalars(select(Entity).where(Entity.id.in_(entity_ids)))
        }
        for (instance, service), entity_id in zip(pairs, entity_ids, strict=True):
            if not _internal(entities.get(entity_id)):
                continue
            items.append(
                PortalFirewallObject(
                    id=entity_id,
                    kind=EntityKind.SERVICE_INSTANCE,
                    name=f"{service.name} {instance.environment.value}"[:200],
                    environment=instance.environment,
                    service_id=service.id,
                )
            )
    needle = query.q.casefold() if query.q is not None else None
    items = sorted(
        (
            o
            for o in items
            if (needle is None or needle in o.name.casefold() or needle in o.id)
            and (query.cursor is None or o.id > query.cursor)
        ),
        key=lambda o: o.id,
    )
    page = items[: query.limit]
    following = page[-1].id if len(items) > query.limit else None
    return page, following


async def create_firewall_request(
    session: AsyncSession, principal: Principal, body: PortalFirewallRequestCreate, now: datetime
) -> str:
    group = routing.NETWORK_SECURITY
    _check_create(principal, TicketType.FIREWALL_REQUEST, group, None)
    source = await _firewall_object(session, principal, body.source_id, body.environment)
    destination = await _firewall_object(session, principal, body.destination_id, body.environment)
    missing = [
        name
        for name, found in (("sourceId", source), ("destinationId", destination))
        if found is None
    ]
    if missing or source is None or destination is None:
        error = ApiError(
            422,
            ErrorCode.VALIDATION_FAILED,
            "Choose objects from the inventory or zones, in the chosen environment",
            {"field": missing[0], "fields": list(missing), "reason": "not_in_inventory"},
        )
        raise await refuse(session, principal, FIREWALL, error)
    if body.temporary_until is not None:
        if body.temporary_until <= now:
            raise invalid("temporaryUntil", "in_past", "The expiry must lie in the future")
        if body.temporary_until > now + MAX_TEMPORARY_RULE:
            raise invalid("temporaryUntil", "too_long", "A temporary rule lasts at most a year")
    justification = free_text(body.justification, "justification")
    protocol, port = PORT_SERVICES[body.service]
    expiry = (
        f"temporary, expires {_minute(body.temporary_until)}"
        if body.temporary_until is not None
        else "permanent"
    )
    lines = [
        "**Firewall request from the staff portal**",
        "",
        f"- Source: {escape(source.display_name)} ({escape(body.source_id)})",
        f"- Destination: {escape(destination.display_name)} ({escape(body.destination_id)})",
        f"- Service: {body.service.value} ({protocol}/{port})",
        f"- Environment: {body.environment.value}",
        f"- Duration: {expiry}",
        "",
        "**Justification**",
        "",
        quote(justification),
    ]
    title = (
        f"{body.service.value.upper()} from {source.display_name} to "
        f"{destination.display_name} ({body.environment.value})"
    )
    ticket_id = await _insert(
        session,
        principal,
        ticket_type=TicketType.FIREWALL_REQUEST,
        title=title,
        description_md="\n".join(lines),
        priority=routing.firewall_priority(body.environment),
        group_id=group,
        now=now,
        payload={
            "verb": "requested",
            "object": "a firewall rule",
            "sourceId": body.source_id,
            "destinationId": body.destination_id,
            "service": body.service.value,
            "environment": body.environment.value,
            "temporaryUntil": None
            if body.temporary_until is None
            else body.temporary_until.isoformat(),
        },
    )
    await records.record_firewall(
        session,
        records.FirewallRecord(
            ticket_id=ticket_id,
            source_id=body.source_id,
            destination_id=body.destination_id,
            service=body.service,
            protocol=protocol,
            port=port,
            environment=body.environment,
            temporary_until=body.temporary_until,
        ),
        display_name=f"Requested: {title}",
        owner_id=destination.owner_id,
        technical_owner_group_id=group,
        reason=justification,
    )
    return ticket_id


def check_catalog_access(principal: Principal) -> None:
    authorize(
        principal,
        Action.PORTAL_CREATE,
        Resource(
            kind=ResourceKind.TICKET,
            ticket_type=TicketType.ACCESS_REQUEST,
            classification=routing.CLASSIFICATION,
            requester_id=principal.user_id,
            creator_id=principal.user_id,
        ),
    )


async def list_entitlements(
    session: AsyncSession, principal: Principal, query: EntitlementQuery
) -> tuple[list[Entitlement], str | None]:
    check_catalog_access(principal)
    if query.cursor is not None and query.cursor not in catalog.BY_ID:
        raise invalid("cursor", "invalid", "Invalid cursor")
    items = sorted(
        (r.entitlement for r in (await catalog.resolve(session)).values()), key=lambda e: e.id
    )
    needle = query.q.casefold() if query.q is not None else None
    items = [
        e
        for e in items
        if (query.kind is None or e.kind is query.kind)
        and (query.service_id is None or e.service_id == query.service_id)
        and (needle is None or needle in e.name.casefold() or needle in e.id)
        and (query.cursor is None or e.id > query.cursor)
    ]
    page = items[: query.limit]
    following = page[-1].id if len(items) > query.limit else None
    return page, following


MAX_LIST_BATCHES = 20
_SORT = TicketSort.CREATED_AT
_ORDER = SortOrder.DESC


def _raised(user_id: str) -> ColumnElement[bool]:
    return or_(
        TicketRow.requester_id == user_id,
        TicketRow.created_by == user_id,
        TicketRow.requested_for_id == user_id,
    )


def _raised_by(user_id: str, ticket: LoadedTicket) -> bool:
    row = ticket.row
    return user_id in {row.requester_id, row.created_by, row.requested_for_id}


def _conflicts_for(
    principal: Principal, ticket: LoadedTicket, details: records.AccessDetails | None
) -> list[SodConflict]:
    """A requester who asked for someone else learns only that a conflict exists: no
    ``conflictsWith``, so which entitlement that person holds is not theirs to know."""
    if details is None or not details.sod_conflicts:
        return []
    uid = principal.user_id
    if uid == ticket.row.requested_for_id or uid in ticket.approver_ids:
        return list(details.sod_conflicts)
    return [SodConflict(entitlement_id=details.entitlement_id)]


ITEM_FROM_TICKET: Final = {
    "ticketId": "id",
    "type": "type",
    "title": "title",
    "state": "state",
    "createdAt": "createdAt",
    "updatedAt": "updatedAt",
    "closedAt": "closedAt",
}
"""Every field of :class:`MyRequest` that is a field of the ticket (item name to ticket
name), read from the ticket's serialization as the caller sees it, never from the row:
the ticket masked them there with ``mask_fields`` (AN-093). ``title``, ``updatedAt`` and
``closedAt`` are maskable (``TicketMaskedField``); ``id``, ``type``, ``state`` and
``createdAt`` are what makes a ticket a ticket for every reader (``NEVER_MASKED``)."""

TICKET_MASKED: Final = tuple(
    field for field in MyRequestMaskedField if field.value in ITEM_FROM_TICKET
)
"""The ticket's maskable fields the item carries: named where the ticket names them."""

TICKET_TEXT: Final = frozenset({TicketMaskedField.TITLE, TicketMaskedField.DESCRIPTION_MD})
"""A ticket with its text masked for the caller withholds what the item adds to it, as the
approvals inbox withholds its summary (``actions_api.inbox.MASKED_CONTEXT``, AN-083)."""

ADDED_MASKED: Final = (MyRequestMaskedField.OUTCOME, MyRequestMaskedField.SOD_CONFLICTS)
"""What the item adds to the ticket and the ticket's text masking covers: the outcome
(free text written to the requester, it may repeat the title, AN-083) and the segregation
of duties conflicts (which entitlement is asked for and what the person holds since when).
Masked with ``mask_fields`` like the ticket's own fields; the outcome keeps the marker."""

ADDED_TEXT: Final = frozenset({MyRequestMaskedField.OUTCOME.value})


def _ticket_masked(shown: Mapping[str, JsonValue]) -> frozenset[str]:
    """The names the ticket's serialization lists in its ``maskedFields`` (AN-079)."""
    named = shown.get("maskedFields")
    if not isinstance(named, list):
        return frozenset()
    return frozenset(name for name in named if isinstance(name, str))


def _has_value(value: JsonValue) -> bool:
    return value is not None and value != []


def _view(
    principal: Principal,
    ticket: LoadedTicket,
    view: TicketView,
    details: records.AccessDetails | None,
    steps: TicketSteps | None = None,
) -> MyRequest:
    """The portal item from the ticketing core's serialization in the caller's view
    (CID masked without need-to-know, requester-hidden fields emptied), with the approval
    progress in role terms: status and when, never who decided or is assigned.

    Masking is the ticket's (NFR-07, AN-093): every ticket field comes from the
    serialization, and what the item adds is masked with the same ``mask_fields`` where
    the ticket's text is masked. Being the requester clears nobody: ``cid.reveal`` decided
    in the serialization, and nothing here reveals. A masked value is replaced before the
    item is validated, so not even a validation error can carry it."""
    shown = tickets_service.serialize(principal, ticket, view)
    masked_by_ticket = _ticket_masked(shown)
    row = ticket.row
    payload: dict[str, JsonValue] = {
        name: shown.get(ticket_name) for name, ticket_name in ITEM_FROM_TICKET.items()
    }
    title = payload["title"]
    if not isinstance(title, str) or not title:
        payload["title"] = CID_MASK
    payload |= {
        "outcome": row.outcome_text,
        "reportOutcome": None if row.report_outcome is None else row.report_outcome.value,
        "sodConflicts": [
            c.model_dump(mode="json", by_alias=True)
            for c in _conflicts_for(principal, ticket, details)
        ],
        "approvalSteps": []
        if steps is None
        else [step.progress().model_dump(mode="json", by_alias=True) for step in steps.steps],
    }
    added = (
        [field for field in ADDED_MASKED if _has_value(payload.get(field))]
        if TICKET_TEXT & masked_by_ticket
        else []
    )
    item = mask_fields(payload, added, reveal=False, text_fields=ADDED_TEXT)
    steps_withheld = masks_dates(tickets_service.masked_for(principal, ticket)) and any(
        step.status in DECIDED_STEP for step in ([] if steps is None else steps.steps)
    )
    if steps_withheld:
        item["approvalSteps"] = _steps_without_time(item.get("approvalSteps"))
    item["maskedFields"] = [
        field.value
        for field in MyRequestMaskedField
        if field in added
        or (field in TICKET_MASKED and field.value in masked_by_ticket)
        or (field is MyRequestMaskedField.APPROVAL_STEPS_DECIDED_AT and steps_withheld)
    ]
    return MyRequest.model_validate(item)


STEP_TIME: Final = "decidedAt"


def _steps_without_time(steps: JsonValue) -> JsonValue:
    """The approval progress without when each step was decided (AN-105): on a ticket whose
    ``updatedAt`` or ``closedAt`` is masked for the caller, a decision's time is the
    ``updatedAt`` of that moment and a rejection's the ``closedAt``. Withheld with the
    ticket's own ``mask_fields``; the status of each step stays."""
    if not isinstance(steps, list):
        return steps
    return [
        mask_fields(step, [STEP_TIME], reveal=False) if isinstance(step, dict) else step
        for step in steps
    ]


async def get_my_request(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    request: Request | None,
) -> MyRequest:
    """A portal item the caller raised, is the subject of, or has an approval step on,
    read through ``tickets.service.require_view`` (requester view accepted)."""
    ticket, view = await tickets_service.require_view(
        session, principal, ticket_id, now, requester_view=True
    )
    uid = principal.user_id
    if ticket.row.source != SOURCE or not (_raised_by(uid, ticket) or uid in ticket.approver_ids):
        raise not_found()
    details = await records.access_details(session, [ticket.row.id])
    steps = await ticket_steps(session, [ticket.row])
    result = _view(principal, ticket, view, details.get(ticket.row.id), steps.get(ticket.row.id))
    if request is not None:
        await tickets_service.audit_reads(session, principal, request, [ticket])
    return result


async def list_my_requests(
    session: AsyncSession,
    principal: Principal,
    query: MyRequestQuery,
    now: datetime,
    request: Request,
) -> tuple[list[MyRequest], str | None]:
    """Portal items the caller raised or that are for them, newest first."""
    filters: list[ColumnElement[bool]] = [
        TicketRow.source == SOURCE,
        _raised(principal.user_id),
    ]
    if query.status is TicketStatusFilter.OPEN:
        filters.append(TicketRow.closed_at.is_(None))
    elif query.status is TicketStatusFilter.CLOSED:
        filters.append(TicketRow.closed_at.is_not(None))
    listing = tickets_service.Listing(
        filters=tuple(filters),
        sort=_SORT,
        order=_ORDER,
        check=lambda ticket, _view: _raised_by(principal.user_id, ticket),
    )
    found, following = await tickets_service.scan_views(
        session,
        principal,
        listing,
        now,
        after=decode_cursor(query.cursor, _SORT, _ORDER),
        limit=query.limit,
        requester_view=True,
        max_batches=MAX_LIST_BATCHES,
    )
    details = await records.access_details(session, [t.row.id for t, _ in found])
    steps = await ticket_steps(session, [t.row for t, _ in found])
    views = [_view(principal, t, v, details.get(t.row.id), steps.get(t.row.id)) for t, v in found]
    await tickets_service.audit_reads(session, principal, request, [t for t, _ in found])
    return views, None if following is None else encode_cursor(following)
