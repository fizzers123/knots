"""``TicketQuery`` to a :class:`~vibesoar_api.tickets.service.Listing` (KN-011).

Each filter has two halves:

- a SQL pre-filter that narrows the rows (a superset of the answer, using the indexes of
  migration 0011), and
- a per-ticket check with the policy data, which decides.

**No oracle through filters, sorts or ``q``** (one rule, KN-011, AN-085): a field the
caller does not see on a ticket (a CID field without need-to-know, or a field the requester
view hides) never takes part in a filter or a sort, so its value never decides whether a
ticket is listed or where. A filter or sort that reads only such a field leaves the ticket
out, whatever the value; one that also reads facts the caller sees decides on those:

- ``priority``, ``assignmentGroupId``, ``assigneeId``, ``requesterId``, ``parentId`` and
  ``slaStatus`` read their own field (``fields``); each sort reads its field
  (``SORT_FIELD``);
- ``tag`` and ``excludeTag`` with a team tag read ``tags``; the system tags (``testing``)
  stay visible on a masked ``tags`` (``service.serialize``), so they decide for everyone;
- ``involved=me`` and the ``involved`` queue decide on the involvement the caller sees
  (:func:`involved_in_sight`): an assignee, requester or creator masked as CID is no
  involvement, a watch, a mention or an approval still is. The requester view's hidden
  fields name staff, who never read in that view, so they need no such step;
- a queue's own filters name the fields they read in ``base_fields`` (``queues.service``).

``q`` matches the title only where the caller sees the title, so a masked CID title cannot
be probed letter by letter. Row level security stays the first layer; nothing here widens
what it returns.

**Read scope in SQL** (:func:`reader_scope`): every list is narrowed to a superset of
what the caller may read, then each ticket passes the read policy. Both halves read the
active ``PolicySet`` (``vibesoar_policy.active_policy()``, CF-012), so a list and a single
read follow the same rules under any policy.

**Canary test items** (decision G3, GP-006): ``soc_lead`` and ``auditor`` read them, read
only; like every ``testing`` item they show only with ``includeTesting=true``.

**Involvement** (``involved=me``): the SQL half selects tickets where the caller is
requester, creator, assignee, the person a request is for, watcher, approver (decided or
assigned), mentioned or data owner; the check is ``vibesoar_policy.involved`` on top of
the read policy. Watches and mentions put a ticket in the list only if the caller can
read it anyway: they never grant access and never lift the classification cap.

**Tags** (LV-014, LIVE L12): ``tag`` is "any of", ``excludeTag`` "none of", and
``testing`` is always excluded unless ``includeTesting=true``
(``TicketQuery.excluded_tags``). Every list, queue, queue count and the home page go
through :func:`from_query`, so they all share this default. The check decides on the
tags the caller sees (``tagging.visible_tags``), the SQL half narrows by ``tag`` and by
the excluded system tags.
"""

from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime
from typing import Final

from sqlalchemy import ColumnElement, and_, exists, false, not_, or_, select
from sqlalchemy.orm import aliased

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.canary_items import canary_item_sql
from vibesoar_api.tickets.pagination import SORT_FIELD
from vibesoar_api.tickets.service import (
    MENTION,
    SLA_FIELD,
    ItemCheck,
    Listing,
    LoadedTicket,
    awaiting_decision_sql,
    breach_parent_types,
    closed_work,
    hidden_fields,
    masked_for,
    open_work,
)
from vibesoar_api.tickets.sla import AT_RISK, sla_status
from vibesoar_api.tickets.tagging import system_tags, tagged_any, tagged_none, visible_tags
from vibesoar_contracts.enums import (
    ApprovalSubjectType,
    Classification,
    InvolvedFilter,
    SlaStatus,
    TicketStatusFilter,
    TicketType,
)
from vibesoar_contracts.tags import SYSTEM_TAGS
from vibesoar_contracts.tickets import TicketMaskedField, TicketQuery
from vibesoar_db.models import Approval as ApprovalRow
from vibesoar_db.models import Notification, TicketWatcher
from vibesoar_db.models import Provenance as ProvenanceRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketSlaClock as ClockRow
from vibesoar_policy import Action, PolicySet, TicketView, active_policy, involved, readable_grants
from vibesoar_policy.classification import BUSINESS_ROLES, PORTAL_ROLES, has_business_role
from vibesoar_policy.engine import Scope, globally_read_types
from vibesoar_policy.testing import matches_tag_filter, reads_test_items

TAGS_FIELD: Final = "tags"


def involved_in_sight(principal: Principal, ticket: LoadedTicket) -> bool:
    """``vibesoar_policy.involved`` on the facts the caller sees (AN-085): an assignee,
    requester or creator the caller reads masked takes no part, so whether the caller is
    the masked one never shows; a watch, a mention or an approval still counts."""
    masked = masked_for(principal, ticket)
    resource = ticket.resource
    seen = replace(
        resource,
        assignee_id=None if TicketMaskedField.ASSIGNEE_ID in masked else resource.assignee_id,
        requester_id=None if TicketMaskedField.REQUESTER_ID in masked else resource.requester_id,
        creator_id=None if TicketMaskedField.CREATED_BY in masked else resource.creator_id,
    )
    return involved(principal, seen)


def _like(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def watched_by(user_id: str) -> ColumnElement[bool]:
    return TicketRow.id.in_(select(TicketWatcher.ticket_id).where(TicketWatcher.user_id == user_id))


def _approver(user_id: str) -> ColumnElement[bool]:
    return TicketRow.id.in_(
        select(ApprovalRow.subject_id).where(
            ApprovalRow.subject_type == ApprovalSubjectType.TICKET,
            or_(ApprovalRow.approver_id == user_id, ApprovalRow.assigned_to == user_id),
        )
    )


def _raised_by(user_id: str) -> list[ColumnElement[bool]]:
    return [
        TicketRow.requester_id == user_id,
        TicketRow.created_by == user_id,
        TicketRow.requested_for_id == user_id,
    ]


def _data_owner(user_id: str) -> ColumnElement[bool]:
    return TicketRow.id.in_(
        select(ProvenanceRow.request_ticket_id).where(ProvenanceRow.business_owner_id == user_id)
    )


def involvement(principal: Principal) -> ColumnElement[bool]:
    """Superset of ``vibesoar_policy.involved`` in SQL: the ``involved=me`` filter. It
    includes watches and mentions, which grant nothing; the read policy decides."""
    uid = principal.user_id
    return or_(
        *_raised_by(uid),
        TicketRow.assignee_id == uid,
        watched_by(uid),
        _approver(uid),
        TicketRow.id.in_(
            select(Notification.ticket_id).where(
                Notification.user_id == uid, Notification.kind == MENTION
            )
        ),
        _data_owner(uid),
    )


def _breach_parents(principal: Principal, types: Sequence[TicketType]) -> ColumnElement[bool]:
    """Superset of the ``breach_parent`` scope in SQL (AN-058, ADR 0028 PD7): a ticket of
    ``types`` that is the **direct** parent of a ``data_breach`` the caller works (one of
    their teams, or assigned to them). The policy still decides each ticket."""
    child = aliased(TicketRow)
    worked = [child.assignee_id == principal.user_id]
    if principal.group_ids:
        worked.append(child.assignment_group_id.in_(sorted(principal.group_ids)))
    return and_(
        TicketRow.type.in_(types),
        TicketRow.id.in_(
            select(child.parent_id).where(
                child.type == TicketType.DATA_BREACH,
                child.parent_id.is_not(None),
                or_(*worked),
            )
        ),
    )


def _read_scopes(policy: PolicySet, principal: Principal) -> frozenset[Scope]:
    """The ``ticket.read`` scopes that ``policy`` gives the caller's business and portal
    roles. A role without the rule adds none; ``Scope(...)`` refuses anything that is not
    a scope."""
    scopes: set[Scope] = set()
    for role in principal.roles:
        if role not in BUSINESS_ROLES and role not in PORTAL_ROLES:
            continue
        scope = policy.rules.get(role, {}).get(Action.TICKET_READ)
        if scope is not None:
            scopes.add(Scope(scope))
    return frozenset(scopes)


def reader_scope(principal: Principal) -> tuple[ColumnElement[bool], ...]:
    """The read scope of ``ticket.read`` in SQL, a superset of what the policy allows
    (security review L4), so lists scan little more than the caller may see:

    - always: tickets the caller raised (requester, creator, the person it is for), an
      approval step of theirs (decided or assigned), and explicit grants;
    - business roles also: their teams, assigned to them, data owner of (``read
      involvement``); with scope ``provenance`` internal request tickets behind a
      provenance record; with scope ``approval`` tickets waiting for approval; the
      ticket types a role reads with scope ``global`` by type (the SOC and every firewall
      request, change and recertification, GP-009, ``engine.globally_read_types``); with
      scope ``breach_parent`` by type the direct parents of the breaches they work
      (AN-058, ``service.breach_parent_types``);
    - roles that read canary test items (``soc_lead``, decision G3): the canary items
      (``canary_items.canary_item_sql``); lists still hide them unless ``includeTesting``;
    - no narrowing at all for a role that reads every ticket (``auditor``).

    Watches and mentions are not part of it: they never grant reading. The policy still
    decides each ticket, and row level security filters before both.

    The scopes and ticket types come from the active ``PolicySet`` (CF-012), and the SQL
    is built from enum members only: a ``Scope`` picks a fixed term, and the ticket types
    are bound as ``TicketType`` values. Nothing of a policy reaches the SQL as text.
    """
    reading = _read_scopes(active_policy(), principal)
    business = has_business_role(principal)
    if business and Scope.GLOBAL in reading:
        return ()
    uid = principal.user_id
    terms: list[ColumnElement[bool]] = []
    granted = sorted(readable_grants(principal))
    if granted:
        terms.append(TicketRow.id.in_(granted))
    if reading:
        terms += [*_raised_by(uid), _approver(uid)]
    if business:
        terms += [TicketRow.assignee_id == uid, _data_owner(uid)]
        if principal.group_ids:
            terms.append(TicketRow.assignment_group_id.in_(sorted(principal.group_ids)))
        if Scope.PROVENANCE in reading:
            terms.append(
                and_(
                    TicketRow.classification == Classification.INTERNAL,
                    TicketRow.id.in_(select(ProvenanceRow.request_ticket_id)),
                )
            )
        if Scope.APPROVAL in reading:
            terms.append(awaiting_decision_sql())
        by_type = sorted(TicketType(t) for t in globally_read_types(principal.roles))
        if by_type:
            terms.append(TicketRow.type.in_(by_type))
        parents = sorted(breach_parent_types(principal))
        if parents:
            terms.append(_breach_parents(principal, parents))
    if reads_test_items(principal.roles):
        terms.append(canary_item_sql())
    return (or_(*terms) if terms else false(),)


def _status(status: TicketStatusFilter) -> tuple[ColumnElement[bool], ...]:
    if status is TicketStatusFilter.OPEN:
        return (open_work(),)
    if status is TicketStatusFilter.CLOSED:
        return (closed_work(),)
    return ()


def _breached_sql(now: datetime) -> ColumnElement[bool]:
    """A clock breached at ``now``, as ``sla.is_breached``: stored, open past due or met
    late."""
    return exists().where(
        ClockRow.ticket_id == TicketRow.id,
        or_(
            ClockRow.breached.is_(True),
            and_(ClockRow.met_at.is_(None), ClockRow.due_at < now),
            ClockRow.met_at > ClockRow.due_at,
        ),
    )


def _due_soon_sql(now: datetime) -> ColumnElement[bool]:
    return exists().where(
        ClockRow.ticket_id == TicketRow.id,
        ClockRow.met_at.is_(None),
        ClockRow.due_at <= now + AT_RISK,
    )


def sla_status_sql(statuses: Sequence[SlaStatus], now: datetime) -> ColumnElement[bool]:
    """Tickets whose ``SlaStatus`` at ``now`` is one of ``statuses`` (exact; the check
    decides again with the hydrated clocks and the caller's view)."""
    breached, soon = _breached_sql(now), _due_soon_sql(now)
    terms = {
        SlaStatus.BREACHED: breached,
        SlaStatus.AT_RISK: and_(not_(breached), soon),
        SlaStatus.OK: and_(not_(breached), not_(soon)),
    }
    return or_(*(terms[s] for s in dict.fromkeys(statuses)))


def _in_range(created_at: datetime, start: datetime | None, end: datetime | None) -> bool:
    return (start is None or created_at >= start) and (end is None or created_at <= end)


def from_query(
    principal: Principal,
    query: TicketQuery,
    now: datetime,
    *,
    base: tuple[ColumnElement[bool], ...] = (),
    base_check: ItemCheck | None = None,
    base_fields: frozenset[str] = frozenset(),
) -> Listing:
    """The listing for ``query`` at ``now`` (SLA status), on top of a queue's ``base``
    filters and check; ``base_fields`` are the ticket fields those read.

    The SQL half of an excluded tag filter covers only the system tags: every view shows
    them, so it is exact for them. Team tags are excluded by the check on the tags the
    caller sees."""
    filters: list[ColumnElement[bool]] = [*base, *reader_scope(principal), *_status(query.status)]
    filtered_json_fields: set[str] = set(base_fields)
    if query.type:
        filters.append(TicketRow.type.in_(query.type))
        filtered_json_fields.add("type")
    if query.state:
        filters.append(TicketRow.state.in_(query.state))
        filtered_json_fields.add("state")
    if query.status is not TicketStatusFilter.ALL:
        filtered_json_fields.add("state")
    if query.priority:
        filters.append(TicketRow.priority.in_(query.priority))
        filtered_json_fields.add("priority")
    if query.classification:
        filters.append(TicketRow.classification.in_(query.classification))
        filtered_json_fields.add("classification")
    if query.assignment_group_id:
        filters.append(TicketRow.assignment_group_id.in_(query.assignment_group_id))
        filtered_json_fields.add("assignmentGroupId")
    if query.assignee_id is not None:
        filters.append(TicketRow.assignee_id == query.assignee_id)
        filtered_json_fields.add("assigneeId")
    if query.requester_id is not None:
        filters.append(TicketRow.requester_id == query.requester_id)
        filtered_json_fields.add("requesterId")
    if query.parent_id is not None:
        filters.append(TicketRow.parent_id == query.parent_id)
        filtered_json_fields.add("parentId")
    if query.created_from is not None:
        filters.append(TicketRow.created_at >= query.created_from)
        filtered_json_fields.add("createdAt")
    if query.created_to is not None:
        filters.append(TicketRow.created_at <= query.created_to)
        filtered_json_fields.add("createdAt")
    wanted_sla = frozenset(query.sla_status)
    if wanted_sla:
        filters.append(sla_status_sql(query.sla_status, now))
        filtered_json_fields.add(SLA_FIELD)
    needle = None if query.q is None else query.q.strip().casefold()
    if query.q is not None:
        pattern = _like(query.q.strip())
        filters.append(or_(TicketRow.id.ilike(pattern), TicketRow.title.ilike(pattern)))
    if query.involved is InvolvedFilter.ME:
        filters.append(involvement(principal))
    wanted_tags = frozenset(query.tag)
    excluded_tags = query.excluded_tags
    if (wanted_tags | frozenset(query.exclude_tag)) - SYSTEM_TAGS:
        filtered_json_fields.add(TAGS_FIELD)
    if wanted_tags:
        filters.append(tagged_any(wanted_tags))
    if excluded_tags & SYSTEM_TAGS:
        filters.append(tagged_none(excluded_tags & SYSTEM_TAGS))
    sort_field = SORT_FIELD[query.sort]

    def check(ticket: LoadedTicket, view: TicketView) -> bool:
        hidden = hidden_fields(principal, ticket, view)
        if sort_field in hidden or filtered_json_fields & hidden:
            return False
        if needle is not None:
            in_id = "id" not in hidden and needle in ticket.model.id.casefold()
            in_title = "title" not in hidden and needle in ticket.model.title.casefold()
            if not (in_id or in_title):
                return False
        if not _in_range(ticket.model.created_at, query.created_from, query.created_to):
            return False
        if wanted_sla and sla_status(ticket.model.sla, now) not in wanted_sla:
            return False
        if query.involved is InvolvedFilter.ME and not involved_in_sight(principal, ticket):
            return False
        shown_tags = (
            system_tags(ticket.model.tags)
            if TAGS_FIELD in hidden
            else visible_tags(ticket.model.tags, view)
        )
        if not matches_tag_filter(shown_tags, any_of=wanted_tags, none_of=excluded_tags):
            return False
        return base_check is None or base_check(ticket, view)

    return Listing(filters=tuple(filters), sort=query.sort, order=query.order, check=check)
