"""Loading tickets under row level security and the read policy.

Every query runs in the request's authorized session, so PostgreSQL already hides rows
above the caller's clearance (RLS). On top of that each ticket passes the read policy
(``vibesoar_policy.ticket_view``: scope, roles, grants, involvement), so lists show
exactly what ``getTicket`` would show. Tickets are always loaded with ``select()``,
never ``session.get()``, so a cached object can never bypass row level security.

**Views (ADR 0012, KN-011).** A caller reads a ticket in the ``full`` view (a business
role or a grant) or in the ``requester`` view (only through ``employee``: they raised it
or are named on it). Deny by default: :func:`readable` and :func:`require_readable`
accept the full view only, so every module that reads ticket-bound data (actions,
entities, context, compliance, ...) answers 404 to a requester-view caller unless it
opts in with ``requester_view=True``. Only ``getTicket``, the lists, watching, the
activity feed and ticket decisions opt in.

**Breach parents (AN-058, ADR 0028 PD7).** :func:`hydrate` also loads, per incident, who
works each of its ``data_breach`` children (:func:`breach_children`), so the policy's
``breach_parent`` scope lets the controller's DPO team read the incident their breach comes
from: read only, CID masked, no signals, no work, no watch (``watchers``). The lists know
it in SQL too (``listing.reader_scope``), so a list and a single read agree.

**Involvement.** :func:`hydrate` loads what the policy needs to decide involvement
(``vibesoar_policy.involved``): watchers, approvers (decided or assigned through
``approvals.assigned_to``), the routed step assignees, mentions (``notifications`` of
kind ``mention``) and the person a request is for. These queries run in the caller's
session too; ``ticket_watchers`` follows the ticket under row level security.
"""

import logging
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Final

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import ColumnElement, Integer, Row, and_, cast, func, not_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.audit import record_ticket_read
from vibesoar_api.authz import serialize_ticket, ticket_resource
from vibesoar_api.authz.serializers import with_html
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import canary_items, pagination
from vibesoar_api.tickets.pagination import Position, decode_cursor, encode_cursor
from vibesoar_api.tickets.sla import is_breached, next_open_due, sla_status
from vibesoar_api.tickets.tagging import system_tags, tags_of, visible_tags
from vibesoar_contracts.enums import (
    ApprovalSubjectType,
    Classification,
    ErrorCode,
    SlaStatus,
    SortOrder,
    TicketSort,
    TicketType,
)
from vibesoar_contracts.tickets import SlaClock, Ticket, TicketLegalHold, TicketMaskedField
from vibesoar_contracts.workflows import workflow_for
from vibesoar_db.models import ActivityEntry as ActivityRow
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import EntityAlias, Notification, TicketService, TicketWatcher
from vibesoar_db.models import LegalHold as HoldRow
from vibesoar_db.models import LegalHoldObject as HoldObjectRow
from vibesoar_db.models import Provenance as ProvenanceRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketSlaClock as ClockRow
from vibesoar_policy import (
    Action,
    ApprovalRecord,
    Resource,
    TicketScope,
    TicketView,
    active_policy,
    can,
    ticket_fields_to_mask,
    ticket_view,
)
from vibesoar_policy.config.vocabulary import BREACH_PARENT_TYPES
from vibesoar_policy.engine import Scope
from vibesoar_policy.four_eyes import requirement_for_request
from vibesoar_policy.model import DECISION_STATES, WAITING_FOR_APPROVAL, awaiting_decision
from vibesoar_policy.testing import is_canary_item

CLOSED_STATES = frozenset({"resolved", "closed", "rejected"})
"""Closed states of the original (KNOTS) workflows. Kept for callers that compare a
state by name; lists use :func:`closed_work`, which follows every workflow."""

SLA_FIELD: Final = "sla"
"""JSON name of the SLA clocks: hidden in the requester view (:data:`REQUESTER_HIDDEN`),
so SLA filters, the SLA sort and SLA counts never use a ticket there (no oracle)."""

MENTION: Final = "mention"
"""``notifications.kind`` of a mention: the record of who was mentioned on a ticket."""

SCAN_BATCH = 100
LIST_MAX_BATCHES: Final = 20
"""A list request examines at most this many batches (2 000 rows) per page."""
COUNT_MAX_BATCHES: Final = 50
"""A queue count examines at most this many batches (5 000 rows)."""

log = logging.getLogger(__name__)

REQUESTER_HIDDEN: Final = frozenset(
    {
        "priority",
        "assignmentGroupId",
        "assigneeId",
        "parentId",
        "slaPolicyId",
        "sla",
        "serviceIds",
        "source",
        "cidFields",
        "legalHolds",
    }
)
"""Fields the requester view never shows (plus ``createdBy`` unless it is the requester,
:func:`requester_hidden`): priority, the team and who works it, links to internal work
items, SLA targets, affected services, where it came from (ADR 0012) and the legal holds
that hold it (ADR 0029 IR7: a requester is never told). They are
emptied in the response and filters on them never match a requester-view ticket (no
oracle)."""


@dataclass(frozen=True)
class LoadedTicket:
    row: TicketRow
    model: Ticket
    data_owner_id: str | None = None
    approvals: tuple[ApprovalRecord, ...] = field(default_factory=tuple)
    provenance_links: tuple[TicketScope, ...] = field(default_factory=tuple)
    watcher_ids: frozenset[str] = frozenset()
    approver_ids: frozenset[str] = frozenset()
    """Who decided a step or has one assigned (``approvals.assigned_to``)."""
    step_assignees: tuple[str, ...] = ()
    mentioned_ids: frozenset[str] = frozenset()
    canary_item: bool = False
    """A canary test item (``canary_items``, decision G3): read only, for ``soc_lead`` and
    ``auditor``."""
    breach_children: tuple[TicketScope, ...] = field(default_factory=tuple)
    """Who works each ``data_breach`` child of this incident (:func:`breach_children`)."""

    @property
    def resource(self) -> Resource:
        base = ticket_resource(
            self.model,
            created_by=self.model.created_by,
            data_owner_id=self.data_owner_id,
            provenance_links=self.provenance_links,
        )
        return replace(
            base,
            requested_for_id=self.row.requested_for_id,
            watcher_ids=self.watcher_ids,
            approver_ids=self.approver_ids,
            step_assignees=self.step_assignees,
            mentioned_ids=self.mentioned_ids,
            canary_item=self.canary_item,
            breach_children=self.breach_children,
        )

    def view(self, principal: Principal) -> TicketView | None:
        """How the caller sees this ticket, ``None`` if not at all. Never an insider case,
        for anyone (AN-023, the second layer after :func:`not_insider_case`): a module that
        selects tickets itself and hydrates them still cannot read one through here."""
        if self.row.type is TicketType.INSIDER_CASE:
            return None
        return ticket_view(principal, self.resource)


def not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Ticket not found")


def to_contract(
    row: TicketRow,
    clocks: Iterable[ClockRow],
    now: datetime,
    service_ids: Iterable[str] = (),
    tags: Iterable[str] = (),
    legal_holds: Iterable[TicketLegalHold] = (),
) -> Ticket:
    sla = [
        SlaClock(
            name=c.name,
            due_at=c.due_at,
            met_at=c.met_at,
            breached=is_breached(c.due_at, c.met_at, c.breached, now),
        )
        for c in sorted(clocks, key=lambda c: (c.due_at, c.name))
    ]
    return Ticket(
        id=row.id,
        type=row.type,
        title=row.title,
        description_md=row.description_md,
        state=row.state,
        priority=row.priority,
        classification=row.classification,
        cid_fields=[TicketMaskedField(name) for name in row.cid_fields],
        assignment_group_id=row.assignment_group_id,
        assignee_id=row.assignee_id,
        requester_id=row.requester_id,
        created_by=row.created_by,
        parent_id=row.parent_id,
        created_at=row.created_at,
        updated_at=row.updated_at,
        closed_at=row.closed_at,
        due_at=row.due_at,
        source=row.source,
        service_ids=sorted(service_ids),
        sla_policy_id=row.sla_policy_id,
        sla=sla,
        tags=sorted(tags),
        legal_holds=list(legal_holds),
    )


async def data_owners(session: AsyncSession, ticket_ids: Sequence[str]) -> dict[str, str]:
    """Business owner per request ticket, from the provenance it created (VS-015)."""
    if not ticket_ids:
        return {}
    rows = await session.execute(
        select(ProvenanceRow.request_ticket_id, ProvenanceRow.business_owner_id)
        .where(
            ProvenanceRow.request_ticket_id.in_(ticket_ids),
            ProvenanceRow.business_owner_id.is_not(None),
        )
        .order_by(ProvenanceRow.object_id)
    )
    owners: dict[str, str] = {}
    for ticket_id, owner in rows:
        if ticket_id is not None and owner is not None:
            owners.setdefault(ticket_id, owner)
    return owners


async def provenance_links(
    session: AsyncSession, ticket_ids: Sequence[str]
) -> dict[str, tuple[TicketScope, ...]]:
    """Per request ticket: who works the tickets that reference an entity it created.

    The request ticket is named by a provenance record (a firewall rule, group or share).
    A ticket "references" that entity when one of its activity entries (system note or
    comment) carries it, or one of its aliases, as ``entityRef``. Runs in the caller's
    session, so row level security hides referencing tickets above their clearance.
    The policy (``Scope.PROVENANCE``) uses this only for ``internal`` request tickets.
    """
    if not ticket_ids:
        return {}
    alias_of_object = select(EntityAlias.alias).where(
        EntityAlias.entity_id == ProvenanceRow.object_id
    )
    rows = await session.execute(
        select(
            ProvenanceRow.request_ticket_id,
            TicketRow.assignment_group_id,
            TicketRow.assignee_id,
        )
        .select_from(ProvenanceRow)
        .join(
            ActivityRow,
            or_(
                ActivityRow.entity_ref == ProvenanceRow.object_id,
                ActivityRow.entity_ref.in_(alias_of_object.scalar_subquery()),
            ),
        )
        .join(TicketRow, TicketRow.id == ActivityRow.ticket_id)
        .where(
            ProvenanceRow.request_ticket_id.in_(ticket_ids),
            TicketRow.id != ProvenanceRow.request_ticket_id,
        )
        .distinct()
        .order_by(
            ProvenanceRow.request_ticket_id, TicketRow.assignment_group_id, TicketRow.assignee_id
        )
    )
    links: dict[str, list[TicketScope]] = {}
    for ticket_id, group_id, assignee_id in rows:
        if ticket_id is not None:
            links.setdefault(ticket_id, []).append(
                TicketScope(assignment_group_id=group_id, assignee_id=assignee_id)
            )
    return {k: tuple(v) for k, v in links.items()}


def breach_parent_rules() -> bool:
    """Whether the active policy reads any ticket type with scope ``breach_parent``. Without
    such a rule (the shipped ``rbac`` baseline) :func:`hydrate` skips the lookup."""
    return any(
        scope is Scope.BREACH_PARENT
        for row in active_policy().type_read_rules.values()
        for scope in row.values()
    )


async def breach_children(
    session: AsyncSession, ticket_ids: Sequence[str]
) -> dict[str, tuple[TicketScope, ...]]:
    """Per ticket: the team and assignee of each of its **direct** ``data_breach``
    children (ADR 0028 PD7), for the policy's ``breach_parent`` scope.

    Runs in the caller's session, like :func:`provenance_links`, so row level security
    hides a child above the caller's clearance: a breach the caller does not see never
    opens its parent to them. Ids and scope columns only."""
    if not ticket_ids:
        return {}
    rows = await session.execute(
        select(TicketRow.parent_id, TicketRow.assignment_group_id, TicketRow.assignee_id)
        .where(
            TicketRow.type == TicketType.DATA_BREACH,
            TicketRow.parent_id.in_(ticket_ids),
        )
        .distinct()
        .order_by(TicketRow.parent_id, TicketRow.assignment_group_id, TicketRow.assignee_id)
    )
    found: dict[str, list[TicketScope]] = {}
    for parent_id, group_id, assignee_id in rows:
        if parent_id is not None:
            found.setdefault(parent_id, []).append(
                TicketScope(assignment_group_id=group_id, assignee_id=assignee_id)
            )
    return {k: tuple(v) for k, v in found.items()}


async def decided_approvals(
    session: AsyncSession, ticket_ids: Sequence[str]
) -> dict[str, tuple[ApprovalRecord, ...]]:
    if not ticket_ids:
        return {}
    rows = await session.scalars(
        select(ApprovalRow)
        .where(
            ApprovalRow.subject_type == ApprovalSubjectType.TICKET,
            ApprovalRow.subject_id.in_(ticket_ids),
            ApprovalRow.decision.is_not(None),
        )
        .order_by(ApprovalRow.step, ApprovalRow.decided_at)
    )
    result: dict[str, list[ApprovalRecord]] = {}
    for row in rows:
        if row.approver_id is None or row.decision is None:
            continue
        result.setdefault(row.subject_id, []).append(
            ApprovalRecord(
                step=row.step, approver_id=row.approver_id, approved=row.decision.value == "approve"
            )
        )
    return {k: tuple(v) for k, v in result.items()}


@dataclass(frozen=True)
class _People:
    """Approvers and routed step assignees of one ticket."""

    approver_ids: frozenset[str]
    step_assignees: tuple[str, ...]


async def approval_people(
    session: AsyncSession, tickets: Sequence[TicketRow]
) -> dict[str, _People]:
    """Per ticket: who decided a step, who has one assigned, and the routed step
    assignees in order.

    A pending assignment (``approvals.assigned_to`` without a decision) names its person
    only while the ticket waits for approval **and** routing applies (every step assigned
    to a distinct person, ``four_eyes.requirement_for_request``). Once the request is
    decided, sent back, or falls back to the usual requirement, the assignees who did not
    decide stop being named (security review L5). Who decided a step stays named.
    """
    if not tickets:
        return {}
    by_id = {t.id: t for t in tickets}
    rows = await session.execute(
        select(
            ApprovalRow.subject_id,
            ApprovalRow.step,
            ApprovalRow.approver_id,
            ApprovalRow.assigned_to,
        )
        .where(
            ApprovalRow.subject_type == ApprovalSubjectType.TICKET,
            ApprovalRow.subject_id.in_(list(by_id)),
        )
        .order_by(ApprovalRow.subject_id, ApprovalRow.step, ApprovalRow.created_at)
    )
    decided: dict[str, set[str]] = {}
    pending: dict[str, set[str]] = {}
    assigned: dict[str, dict[int, str]] = {}
    for ticket_id, step, approver_id, assigned_to in rows:
        decided.setdefault(ticket_id, set())
        if approver_id is not None:
            decided[ticket_id].add(approver_id)
        elif assigned_to is not None:
            pending.setdefault(ticket_id, set()).add(assigned_to)
        if assigned_to is not None:
            assigned.setdefault(ticket_id, {}).setdefault(step, assigned_to)
    result: dict[str, _People] = {}
    for ticket_id, people in decided.items():
        ticket = by_id[ticket_id]
        steps = assigned.get(ticket_id, {})
        ordered = tuple(steps.get(n, "") for n in range(1, max(steps, default=0) + 1))
        routed = active_policy().routed_requirements.get(ticket.type)
        active = (
            ticket.state == WAITING_FOR_APPROVAL
            and routed is not None
            and requirement_for_request(ticket.type, ordered) is routed
        )
        named = people | pending.get(ticket_id, set()) if active else people
        result[ticket_id] = _People(
            approver_ids=frozenset(named), step_assignees=ordered if active else ()
        )
    return result


def _pairs[K: str | None](rows: Iterable[Row[K, str]]) -> dict[str, frozenset[str]]:
    found: dict[str, set[str]] = {}
    for ticket_id, value in rows:
        if ticket_id is not None:
            found.setdefault(ticket_id, set()).add(value)
    return {k: frozenset(v) for k, v in found.items()}


async def watchers(session: AsyncSession, ticket_ids: Sequence[str]) -> dict[str, frozenset[str]]:
    if not ticket_ids:
        return {}
    rows = await session.execute(
        select(TicketWatcher.ticket_id, TicketWatcher.user_id).where(
            TicketWatcher.ticket_id.in_(ticket_ids)
        )
    )
    return _pairs(rows)


async def mentioned(session: AsyncSession, ticket_ids: Sequence[str]) -> dict[str, frozenset[str]]:
    """Who was mentioned on each ticket (``notifications`` of kind ``mention``). Only for
    the ``involved=me`` filter: a mention never grants access, and the list still needs
    ``ticket.read`` for every ticket it shows."""
    if not ticket_ids:
        return {}
    rows = await session.execute(
        select(Notification.ticket_id, Notification.user_id).where(
            Notification.kind == MENTION, Notification.ticket_id.in_(ticket_ids)
        )
    )
    return _pairs(rows)


async def services(session: AsyncSession, ticket_ids: Sequence[str]) -> dict[str, frozenset[str]]:
    if not ticket_ids:
        return {}
    rows = await session.execute(
        select(TicketService.ticket_id, TicketService.service_id).where(
            TicketService.ticket_id.in_(ticket_ids)
        )
    )
    return _pairs(rows)


LEGAL_HOLD_NUMBER_START = 4
"""Where the number of a legal hold id ``LH-<n>`` starts (SQL ``substr``, one-based): holds
ordered at the same time sort by that number."""


async def legal_holds(
    session: AsyncSession, ticket_ids: Sequence[str]
) -> dict[str, list[TicketLegalHold]]:
    """The hold banner (ADR 0029 IR7, AN-024): per ticket, the holds not released that
    hold it, oldest first; ids and dates only, never Legal's reference or reason."""
    if not ticket_ids:
        return {}
    rows = await session.execute(
        select(HoldObjectRow.object_id, HoldRow.id, HoldRow.ordered_at, HoldRow.status)
        .join(HoldRow, HoldRow.id == HoldObjectRow.hold_id)
        .where(
            HoldObjectRow.object_kind == "ticket",
            HoldObjectRow.object_id.in_(ticket_ids),
            HoldRow.status != "released",
        )
        .order_by(
            HoldObjectRow.object_id,
            HoldRow.ordered_at,
            cast(func.substr(HoldRow.id, LEGAL_HOLD_NUMBER_START), Integer),
        )
    )
    found: dict[str, list[TicketLegalHold]] = {}
    for ticket_id, hold_id, ordered_at, status in rows:
        found.setdefault(ticket_id, []).append(
            TicketLegalHold(
                id=hold_id, since=ordered_at, release_requested=status == "release_requested"
            )
        )
    return found


async def hydrate(
    session: AsyncSession, rows: Sequence[TicketRow], now: datetime
) -> list[LoadedTicket]:
    """Contract models (with ``tags``) plus what the policy needs: data owner, earlier
    decisions, provenance links, involvement (watchers, approvers, mentions), whether
    it is a canary test item (``canary_items``) and, for an incident, who works its
    breaches (:func:`breach_children`, only under a policy with a ``breach_parent`` rule)."""
    ids = [r.id for r in rows]
    clocks: dict[str, list[ClockRow]] = {}
    if ids:
        for clock in await session.scalars(select(ClockRow).where(ClockRow.ticket_id.in_(ids))):
            clocks.setdefault(clock.ticket_id, []).append(clock)
    owners = await data_owners(session, ids)
    waiting = [r.id for r in rows if awaiting_decision(r.type, r.state)]
    approvals = await decided_approvals(session, waiting)
    internal = [r.id for r in rows if r.classification is Classification.INTERNAL]
    links = await provenance_links(session, internal)
    parents = [r.id for r in rows if r.type in BREACH_PARENT_TYPES] if breach_parent_rules() else []
    breaches = await breach_children(session, parents)
    people = await approval_people(session, rows)
    watching = await watchers(session, ids)
    mentions = await mentioned(session, ids)
    affected = await services(session, ids)
    tagged = await tags_of(session, ids)
    holds = await legal_holds(session, ids)
    canary_signals = await canary_items.registered_signals(
        session,
        [r.id for r in rows if canary_items.candidate(r.assignment_group_id, tagged.get(r.id, ()))],
    )
    loaded: list[LoadedTicket] = []
    for r in rows:
        approval = people.get(r.id, _People(frozenset(), ()))
        loaded.append(
            LoadedTicket(
                row=r,
                model=to_contract(
                    r,
                    clocks.get(r.id, []),
                    now,
                    affected.get(r.id, frozenset()),
                    tagged.get(r.id, ()),
                    holds.get(r.id, ()),
                ),
                data_owner_id=owners.get(r.id),
                approvals=approvals.get(r.id, ()),
                provenance_links=links.get(r.id, ()),
                watcher_ids=watching.get(r.id, frozenset()),
                approver_ids=approval.approver_ids,
                step_assignees=approval.step_assignees,
                mentioned_ids=mentions.get(r.id, frozenset()),
                canary_item=is_canary_item(
                    tagged.get(r.id, ()), r.assignment_group_id, canary_signals.get(r.id, ())
                ),
                breach_children=breaches.get(r.id, ()),
            )
        )
    return loaded


async def load(
    session: AsyncSession, ticket_id: str, now: datetime, *, for_update: bool = False
) -> LoadedTicket | None:
    """The ticket, or ``None``. **Never an insider case** (ADR 0029 IR4, AN-022): every
    generic ticket-bound route answers 404 for one, to every caller (reveal holders and
    ``auditor`` included), as for a ticket that does not exist. A case's content leaves
    the API only through ``vibesoar_api.insider_cases`` and its pseudonymising serializer.

    ``for_update`` takes FOR NO KEY UPDATE: it still excludes other mutations of the ticket,
    but not the FOR KEY SHARE that inserts referencing it take (activity notes, comments,
    watchers, clocks), so they neither queue behind nor deadlock with it."""
    stmt = (
        select(TicketRow)
        .where(TicketRow.id == ticket_id, TicketRow.type != TicketType.INSIDER_CASE)
        .execution_options(populate_existing=True)
    )
    if for_update:
        stmt = stmt.with_for_update(key_share=True)
    row = await session.scalar(stmt)
    if row is None:
        return None
    return (await hydrate(session, [row], now))[0]


def not_insider_case() -> ColumnElement[bool]:
    """**No list, count or search carries an insider case** (ADR 0029 IR4, AN-023): every
    scan of tickets leaves ``insider_case`` out in SQL, for every reader (the owning team,
    ``auditor`` and a reveal holder included), as :func:`load` does for a single ticket. The
    stub rows of SOC readers come from ``listTicketStubs`` (``tickets.stubs``) only."""
    return TicketRow.type != TicketType.INSIDER_CASE


def readable(principal: Principal, ticket: LoadedTicket) -> bool:
    """Readable in the **full** view. A requester-view caller gets ``False`` (deny by
    default for every ticket-bound read outside the requester view)."""
    return ticket.view(principal) is TicketView.FULL


def breach_parent_types(principal: Principal) -> frozenset[TicketType]:
    """The ticket types ``principal`` reads as the parent of a breach they work (scope
    ``breach_parent`` by type, ADR 0028 PD7), as the engine's ``_reads_breach_parent``
    decides: a role with ``ticket.read`` that works ``data_breach`` in one of the
    principal's teams. Empty for everyone else; the SQL half of the lists uses it."""
    policy = active_policy()
    found: set[TicketType] = set()
    for role in principal.roles:
        if Action.TICKET_READ not in policy.rules.get(role, {}):
            continue
        if policy.work_scope(role, TicketType.DATA_BREACH, principal.group_ids) is None:
            continue
        found.update(
            t
            for t, scope in policy.type_read_rules.get(role, {}).items()
            if scope is Scope.BREACH_PARENT and t in BREACH_PARENT_TYPES
        )
    return frozenset(found)


def read_only_as_breach_parent(principal: Principal, ticket: LoadedTicket) -> bool:
    """Whether the caller reads ``ticket`` **only** as the parent of a breach they work: the
    read policy refuses it once the breach children are left out. Such a read is read only
    (ADR 0028 PD7): no watch, so no notification of the parent reaches the DPO team."""
    if not ticket.breach_children:
        return False
    alone = replace(ticket.resource, breach_children=())
    return (
        ticket_view(principal, ticket.resource) is not None
        and ticket_view(principal, alone) is None
    )


def may_watch(principal: Principal, ticket: LoadedTicket) -> bool:
    """``watchTicket``'s rule (``watchers.watch`` refuses exactly where this is false), and
    ``Ticket.mayWatch`` for the caller (AN-063): ``ticket.watch``, and a read that is not
    only a breach's parent incident (403 ``breach_parent_read_only``). Pure: the route's
    ``authorize`` still records the decision."""
    return bool(can(principal, Action.TICKET_WATCH, ticket.resource)) and not (
        read_only_as_breach_parent(principal, ticket)
    )


def readable_unmasked(principal: Principal, ticket: LoadedTicket) -> bool:
    """Readable, and not only as a masked read: on a ``cid`` ticket ``cid.reveal`` too.

    For ticket-bound data that the serializers cannot mask field by field (action run
    parameters and results, approval notes): a masked reader (bug 5: assignment group,
    auditors, read grants) gets 404 for them, like for a hidden ticket (NFR-07).
    """
    if not readable(principal, ticket):
        return False
    if ticket.model.classification is not Classification.CID:
        return True
    return bool(can(principal, Action.CID_REVEAL, ticket.resource))


async def require_view(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    *,
    for_update: bool = False,
    requester_view: bool = False,
) -> tuple[LoadedTicket, TicketView]:
    """The ticket and the caller's view of it, or 404 when it does not exist or the
    caller may not read it. ``requester_view``: also accept a caller who reads it in the
    requester view only; otherwise they get 404 like everybody else."""
    ticket = await load(session, ticket_id, now, for_update=for_update)
    if ticket is None:
        raise not_found()
    view = ticket.view(principal)
    if view is None or (view is TicketView.REQUESTER and not requester_view):
        raise not_found()
    return ticket, view


async def require_readable(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    *,
    for_update: bool = False,
    unmasked: bool = False,
    requester_view: bool = False,
) -> LoadedTicket:
    """The ticket, or 404 when it does not exist or the caller may not read it (in the
    full view unless ``requester_view``, see :func:`require_view`).

    ``unmasked``: also 404 for a masked-only read of a ``cid`` ticket
    (:func:`readable_unmasked`).
    """
    ticket, _ = await require_view(
        session, principal, ticket_id, now, for_update=for_update, requester_view=requester_view
    )
    if unmasked and not readable_unmasked(principal, ticket):
        raise not_found()
    return ticket


def requester_hidden(ticket: LoadedTicket) -> frozenset[str]:
    """What the requester view hides on this ticket: :data:`REQUESTER_HIDDEN`, and who
    filed it unless that is the requester (staff who filed it stay anonymous, L2)."""
    if ticket.model.created_by is not None and ticket.model.created_by != ticket.model.requester_id:
        return REQUESTER_HIDDEN | {"createdBy"}
    return REQUESTER_HIDDEN


def masked_for(principal: Principal, ticket: LoadedTicket) -> frozenset[str]:
    """JSON names of the CID fields of this ticket the caller reads masked: none with
    need-to-know (``cid.reveal``)."""
    masked = ticket_fields_to_mask(ticket.model.classification, ticket.model.cid_fields)
    if masked and not can(principal, Action.CID_REVEAL, ticket.resource):
        return frozenset(masked)
    return frozenset()


def hidden_fields(principal: Principal, ticket: LoadedTicket, view: TicketView) -> frozenset[str]:
    """JSON names of the fields the caller does not see on this ticket: CID fields
    without need-to-know, plus :data:`REQUESTER_HIDDEN` in the requester view."""
    hidden = requester_hidden(ticket) if view is TicketView.REQUESTER else frozenset()
    return hidden | masked_for(principal, ticket)


def serialize(
    principal: Principal, ticket: LoadedTicket, view: TicketView = TicketView.FULL
) -> dict[str, JsonValue]:
    """The ticket as the caller sees it: CID masked without need-to-know, ``watching`` and
    ``mayWatch`` for the caller (:func:`may_watch`), and in the requester view without
    :data:`REQUESTER_HIDDEN` and with the system tags only (``tagging.visible_tags``).

    A masked ``tags`` keeps the system tags too (AN-085): ``testing`` is the platform's
    marker, never client data, and the lists decide on it for every reader
    (``TicketQuery.excluded_tags``), so withholding it would only make it a probe."""
    model = ticket.model.model_copy(
        update={
            "watching": principal.user_id in ticket.watcher_ids,
            "may_watch": may_watch(principal, ticket),
        }
    )
    payload = serialize_ticket(
        model,
        principal,
        created_by=ticket.model.created_by,
        data_owner_id=ticket.data_owner_id,
    )
    masked = payload.get("maskedFields")
    if isinstance(masked, list) and TicketMaskedField.TAGS in masked:
        payload["tags"] = list(system_tags(ticket.model.tags))
    if view is TicketView.REQUESTER:
        for name in requester_hidden(ticket):
            if name in payload:
                payload[name] = [] if isinstance(payload[name], list) else None
        payload["tags"] = list(visible_tags(ticket.model.tags, view))
        payload = with_html(payload)
    return payload


Check = Callable[[LoadedTicket], bool]
"""Extra per-ticket condition of a list (queues), after the read policy."""
ItemCheck = Callable[[LoadedTicket, TicketView], bool]
"""Per-ticket condition that also depends on the view the caller has."""


@dataclass(frozen=True)
class Listing:
    """What a list shows: SQL pre-filters (a superset), the order, and the per-ticket
    check that decides with the policy data (involvement, hidden fields)."""

    filters: tuple[ColumnElement[bool], ...] = ()
    sort: TicketSort = TicketSort.CREATED_AT
    order: SortOrder = SortOrder.DESC
    check: ItemCheck | None = None


Listed = tuple[LoadedTicket, TicketView]


async def scan_views(
    session: AsyncSession,
    principal: Principal,
    listing: Listing,
    now: datetime,
    *,
    after: Position | None = None,
    limit: int | None = None,
    requester_view: bool = False,
    max_batches: int | None = None,
) -> tuple[list[Listed], Position | None]:
    """Readable tickets of ``listing`` in its order, each with the caller's view.

    With ``limit``, returns at most that many and the position of the **last returned**
    ticket to continue from, or ``None`` when nothing readable follows. Without
    ``limit``, returns all of them. ``requester_view``: include tickets the caller reads
    in the requester view only (else they are skipped, like an unreadable ticket).

    ``max_batches`` caps the work of one request (security review L4): after that many
    batches of :data:`SCAN_BATCH` rows the scan stops and returns what it found, with a
    cursor after the last ticket returned (never after a row the caller may not see),
    or none when it found nothing. With the read scope in SQL
    (``listing.reader_scope``) the cap is only reached when far more rows match than the
    caller may read.
    """
    collected: list[Listed] = []
    position = after
    batches = 0
    while True:
        batches += 1
        stmt = select(TicketRow).where(not_insider_case(), *listing.filters)
        if position is not None:
            stmt = stmt.where(pagination.after(position))
        stmt = pagination.ordered(stmt, listing.sort, listing.order).limit(SCAN_BATCH)
        rows = list(await session.scalars(stmt))
        loaded = await hydrate(session, rows, now)
        for ticket in loaded:
            view = ticket.view(principal)
            if view is None or (view is TicketView.REQUESTER and not requester_view):
                continue
            if listing.check is None or listing.check(ticket, view):
                collected.append((ticket, view))
        if (limit is not None and len(collected) > limit) or len(rows) < SCAN_BATCH:
            break
        if max_batches is not None and batches >= max_batches:
            log.warning("ticket list scan capped", extra={"batches": batches})
            if limit is None or not collected:
                return collected[: limit or None], None
            last, _ = collected[min(limit, len(collected)) - 1]
            return collected[:limit], position_of(last, listing)
        position = position_of(loaded[-1], listing)
    if limit is None or len(collected) <= limit:
        return collected, None
    last, _ = collected[limit - 1]
    return collected[:limit], position_of(last, listing)


def position_of(ticket: LoadedTicket, listing: Listing) -> Position:
    """Where ``ticket`` stands in ``listing``'s order (the cursor after it)."""
    return pagination.position_of(
        ticket.row, listing.sort, listing.order, next_open_due(ticket.model.sla)
    )


async def scan(
    session: AsyncSession,
    principal: Principal,
    filters: Sequence[ColumnElement[bool]],
    now: datetime,
    *,
    limit: int | None = None,
    check: Check | None = None,
) -> tuple[list[LoadedTicket], Position | None]:
    """Tickets matching ``filters`` that the caller reads in the full view, newest
    first (for other modules; lists use :func:`page`)."""
    item_check: ItemCheck | None = None if check is None else (lambda t, _v: check(t))
    found, following = await scan_views(
        session, principal, Listing(filters=tuple(filters), check=item_check), now, limit=limit
    )
    return [t for t, _ in found], following


async def page(
    session: AsyncSession,
    principal: Principal,
    listing: Listing,
    now: datetime,
    *,
    cursor: str | None,
    limit: int,
    request: Request,
) -> dict[str, JsonValue]:
    """A ``Page[Ticket]`` as JSON, CID masked per ticket, ``cid`` reads audited.

    Lists include requester-view tickets, serialized in that view. ``total`` stays
    empty: a list never reports how many tickets exist beyond what it returns.
    """
    items, following = await scan_views(
        session,
        principal,
        listing,
        now,
        after=decode_cursor(cursor, listing.sort, listing.order),
        limit=limit,
        requester_view=True,
        max_batches=LIST_MAX_BATCHES,
    )
    await audit_reads(session, principal, request, [t for t, _ in items])
    return {
        "items": [serialize(principal, t, view) for t, view in items],
        "nextCursor": None if following is None else encode_cursor(following),
        "total": None,
    }


async def count(
    session: AsyncSession, principal: Principal, listing: Listing, now: datetime
) -> int:
    """How many tickets of ``listing`` the caller may read (any view)."""
    return (await count_with_sla(session, principal, listing, now)).total


@dataclass(frozen=True)
class Counts:
    total: int
    at_risk: int
    breached: int


async def count_with_sla(
    session: AsyncSession, principal: Principal, listing: Listing, now: datetime
) -> Counts:
    """How many tickets of ``listing`` the caller may read (any view), and how many of
    them are at risk or breached (``SlaStatus``). A ticket whose SLA the caller does not
    see (requester view, a masked field) counts in ``total`` only, as it shows in the
    list without SLA."""
    found, _ = await scan_views(
        session, principal, listing, now, requester_view=True, max_batches=COUNT_MAX_BATCHES
    )
    statuses = [
        sla_status(t.model.sla, now)
        for t, view in found
        if SLA_FIELD not in hidden_fields(principal, t, view)
    ]
    return Counts(
        total=len(found),
        at_risk=statuses.count(SlaStatus.AT_RISK),
        breached=statuses.count(SlaStatus.BREACHED),
    )


async def audit_reads(
    session: AsyncSession, principal: Principal, request: Request, tickets: Iterable[LoadedTicket]
) -> None:
    """One audit record per ``cid`` ticket returned (NFR-06), committed before the
    response leaves, so data is never delivered without its audit record."""
    audited = False
    for ticket in tickets:
        audited |= await record_ticket_read(
            session,
            principal,
            ticket.model.id,
            ticket.model.classification,
            request=request,
            commit=False,
        )
    if audited:
        await session.commit()


def closed_work() -> ColumnElement[bool]:
    """A closed state of the ticket's own workflow (``WorkflowDefinition.closed_states``),
    the same rule as ``ticket_closed_state()`` that maintains ``closed_at``."""
    return or_(
        *(
            and_(TicketRow.type == t, TicketRow.state.in_(workflow_for(t).closed_states))
            for t in TicketType
        )
    )


def open_work() -> ColumnElement[bool]:
    return not_(closed_work())


def awaiting_decision_sql() -> ColumnElement[bool]:
    """SQL form of ``vibesoar_policy.model.awaiting_decision``: the ticket waits for a
    four-eyes decision (``waiting_for_approval``, or ``assessing`` for an exception)."""
    own = list(DECISION_STATES)
    return or_(
        and_(TicketRow.state == WAITING_FOR_APPROVAL, TicketRow.type.not_in(own)),
        *(
            and_(TicketRow.type == t, TicketRow.state == state)
            for t, state in DECISION_STATES.items()
        ),
    )
