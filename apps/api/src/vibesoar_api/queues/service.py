"""Which queues a caller has and what is in them.

Team queues
    ``<group id>`` (kind ``group``): tickets of one assignment group. Listed for the
    caller's groups, or for every group when a role reads all queues (``auditor``).
    Business roles only. Each carries its team's ``topic`` (ADR 0020 U4), by which the
    sidebar groups them; personal queues carry none.

Personal queues
    - ``mine`` (``assigned_to_me``): tickets assigned to the caller (business roles).
    - ``approvals`` (``approvals``): tickets waiting for a decision the caller may take
      now (four-eyes already applied, so the caller's own requests never show up),
      including routed steps assigned to them (an ``employee`` line manager).
    - ``involved`` (``involved``): requester, creator, assignee, approver, watcher,
      mentioned, the person a request is for or the data owner (``involved=me``).
    - ``requested_by_me`` (``requested_by_me``): the caller is the requester.
    - ``watching`` (``watching``): the caller watches it (roles that may watch).

Canary test items (LIVE L9, decision G3)
    Never in a queue and never in a count: the system team ``knots-canary`` is no queue,
    and every queue leaves its items out. Only the "Show test items" view
    (``includeTesting=true``) of any queue shows the canary items to the people who
    watch canaries (``soc_lead``, ``auditor``), read only.

Every queue takes the filters and sort of ``listTickets`` (``TicketQuery``, default
``status=open``), and counts and lists go through the same row level security and read
policy, so a count never includes a ticket the caller cannot open. An ``employee`` reads
the personal queues in the requester view.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import ColumnElement, and_, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import canary_items, listing, service
from vibesoar_api.tickets.service import ItemCheck, LoadedTicket
from vibesoar_contracts.content_tests import CANARY_TEAM_ID
from vibesoar_contracts.enums import Capability, ErrorCode, QueueKind, Topic
from vibesoar_contracts.platform import Queue, QueueSlaCounts
from vibesoar_contracts.tickets import TicketQuery
from vibesoar_db.models import AssignmentGroup as GroupRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_policy import Action, Context, TicketView, active_policy, can
from vibesoar_policy.classification import has_business_role
from vibesoar_policy.engine import Scope
from vibesoar_policy.testing import reads_test_items

MINE: Final = "mine"
APPROVALS: Final = "approvals"
INVOLVED: Final = "involved"
REQUESTED_BY_ME: Final = "requested_by_me"
WATCHING: Final = "watching"
RESERVED = frozenset({MINE, APPROVALS, INVOLVED, REQUESTED_BY_ME, WATCHING})
"""Queue ids of the personal queues. A group with one of these ids gets no group queue."""


@dataclass(frozen=True)
class QueueSpec:
    id: str
    name: str
    kind: QueueKind
    filters: tuple[ColumnElement[bool], ...] = ()
    capability: Capability | None = None
    group_id: str | None = None
    topic: Topic | None = None
    """The team's topic (ADR 0020 U4); ``None`` on personal queues."""
    check: ItemCheck | None = None
    involved: bool = False
    """The queue is ``involved=me`` whatever the query says."""
    fields: frozenset[str] = frozenset()
    """The ticket fields ``filters`` read (AN-085): a ticket whose field is masked for the
    caller is not in the queue (``listing.from_query``, no oracle). A team queue names none:
    its readers are the team, so the team is their need to know (a known choice)."""


def _has(principal: Principal, action: Action) -> bool:
    """One of the caller's roles has a rule for ``action`` in the active policy."""
    rules = active_policy().rules
    return any(action in rules.get(role, {}) for role in principal.roles)


def _reads_every_queue(principal: Principal) -> bool:
    """One of the caller's roles reads every ticket (scope ``global``) in the active
    policy."""
    rules = active_policy().rules
    return any(
        rules.get(role, {}).get(Action.TICKET_READ) is Scope.GLOBAL for role in principal.roles
    )


def _may_decide(principal: Principal) -> ItemCheck:
    def check(ticket: LoadedTicket, _view: TicketView) -> bool:
        context = Context(approvals=ticket.approvals)
        return bool(can(principal, Action.TICKET_DECIDE, ticket.resource, context))

    return check


def _group_spec(group: GroupRow) -> QueueSpec:
    return QueueSpec(
        id=group.id,
        name=group.name,
        kind=QueueKind.GROUP,
        capability=group.capability,
        group_id=group.id,
        topic=group.topic,
        filters=(TicketRow.assignment_group_id == group.id,),
    )


def _personal_specs(principal: Principal) -> list[QueueSpec]:
    uid = principal.user_id
    reads = _has(principal, Action.TICKET_READ)
    specs: list[QueueSpec] = []
    if reads and has_business_role(principal):
        specs.append(
            QueueSpec(
                id=MINE,
                name="Assigned to me",
                kind=QueueKind.ASSIGNED_TO_ME,
                filters=(TicketRow.assignee_id == uid,),
                fields=frozenset({"assigneeId"}),
            )
        )
    if _has(principal, Action.TICKET_DECIDE):
        specs.append(
            QueueSpec(
                id=APPROVALS,
                name="Waiting for my approval",
                kind=QueueKind.APPROVALS,
                filters=(service.awaiting_decision_sql(),),
                check=_may_decide(principal),
            )
        )
    if reads:
        specs.append(
            QueueSpec(id=INVOLVED, name="Involving me", kind=QueueKind.INVOLVED, involved=True)
        )
        specs.append(
            QueueSpec(
                id=REQUESTED_BY_ME,
                name="Requested by me",
                kind=QueueKind.REQUESTED_BY_ME,
                filters=(TicketRow.requester_id == uid,),
                fields=frozenset({"requesterId"}),
            )
        )
    if _has(principal, Action.TICKET_WATCH):
        specs.append(
            QueueSpec(
                id=WATCHING,
                name="Watching",
                kind=QueueKind.WATCHING,
                filters=(listing.watched_by(uid),),
            )
        )
    return specs


async def _groups(session: AsyncSession, principal: Principal) -> Sequence[GroupRow]:
    """The teams that are the caller's queues. The system team knots-canary (LIVE L9) is
    never a queue: canary work items are tagged testing and found with
    ``includeTesting=true``."""
    if not _has(principal, Action.TICKET_READ) or not has_business_role(principal):
        return []
    hidden = sorted(RESERVED | {CANARY_TEAM_ID})
    stmt = select(GroupRow).where(GroupRow.id.not_in(hidden)).order_by(GroupRow.id)
    if not _reads_every_queue(principal):
        stmt = stmt.where(GroupRow.id.in_(sorted(principal.group_ids)))
    return list(await session.scalars(stmt))


async def specs(session: AsyncSession, principal: Principal) -> list[QueueSpec]:
    groups = [_group_spec(g) for g in await _groups(session, principal)]
    return [*_personal_specs(principal), *groups]


async def find(session: AsyncSession, principal: Principal, queue_id: str) -> QueueSpec:
    """The caller's queue ``queue_id``, or 404 (also for groups the caller cannot see)."""
    for spec in await specs(session, principal):
        if spec.id == queue_id:
            return spec
    raise ApiError(404, ErrorCode.NOT_FOUND, "Queue not found")


def _involved(principal: Principal) -> ItemCheck:
    def check(ticket: LoadedTicket, _view: TicketView) -> bool:
        return listing.involved_in_sight(principal, ticket)

    return check


def _both(first: ItemCheck | None, second: ItemCheck | None) -> ItemCheck | None:
    if first is None or second is None:
        return first or second

    def check(ticket: LoadedTicket, view: TicketView) -> bool:
        return first(ticket, view) and second(ticket, view)

    return check


def _with_test_items(
    base: tuple[ColumnElement[bool], ...], check: ItemCheck | None
) -> tuple[tuple[ColumnElement[bool], ...], ItemCheck]:
    """The queue's own items, or a canary test item (decision G3)."""

    def either(ticket: LoadedTicket, view: TicketView) -> bool:
        return ticket.canary_item or check is None or check(ticket, view)

    return (or_(and_(true(), *base), canary_items.canary_item_sql()),), either


def _listing(
    principal: Principal, spec: QueueSpec, query: TicketQuery, now: datetime
) -> service.Listing:
    """A queue's items: its own filters (and, for ``involved``, involvement), never a
    work item of ``knots-canary``. With "Show test items" (``includeTesting=true``) a
    caller who reads canary test items (``soc_lead``, ``auditor``) also sees them, with
    the query's other filters: the view the people who watch canaries use. Counts use the
    default view, so a canary item never counts in a queue."""
    base: tuple[ColumnElement[bool], ...] = (
        *spec.filters,
        TicketRow.assignment_group_id.is_distinct_from(CANARY_TEAM_ID),
    )
    check = spec.check
    if spec.involved:
        base = (*base, listing.involvement(principal))
        check = _both(check, _involved(principal))
    if query.include_testing and reads_test_items(principal.roles):
        base, check = _with_test_items(base, check)
    return listing.from_query(
        principal, query, now, base=base, base_check=check, base_fields=spec.fields
    )


async def list_queues(session: AsyncSession, principal: Principal, now: datetime) -> list[Queue]:
    """Every queue of the caller with the count of its default list (``status=open``)
    and how many of those are at risk or breached, from the same scan."""
    queues: list[Queue] = []
    default = TicketQuery()
    for spec in await specs(session, principal):
        counts = await service.count_with_sla(
            session, principal, _listing(principal, spec, default, now), now
        )
        queues.append(
            Queue(
                id=spec.id,
                name=spec.name,
                kind=spec.kind,
                capability=spec.capability,
                group_id=spec.group_id,
                topic=spec.topic,
                count=counts.total,
                sla_counts=QueueSlaCounts(at_risk=counts.at_risk, breached=counts.breached),
            )
        )
    return queues


async def queue_page(
    session: AsyncSession,
    principal: Principal,
    queue_id: str,
    query: TicketQuery,
    now: datetime,
    *,
    request: Request,
) -> dict[str, JsonValue]:
    spec = await find(session, principal, queue_id)
    return await service.page(
        session,
        principal,
        _listing(principal, spec, query, now),
        now,
        cursor=query.cursor,
        limit=query.limit,
        request=request,
    )
