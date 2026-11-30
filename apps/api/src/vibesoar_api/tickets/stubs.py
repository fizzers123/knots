"""``listTicketStubs``: insider risk cases as stubs, the only list that carries one (AN-023).

ADR 0029 IR3 gives SOC readers the **stub** of an insider case: its id, type, state, owning
team, created and review dates, and the fixed title "Insider risk case". IR4 leaves insider
cases out of every path from a person. So ``listTickets``, the queues, their counts, the
home page, ``involved=me`` and search never carry an insider case, for any reader
(``service.not_insider_case``), and this route is where the stub rows come from.

**Who:** exactly the readers ``getInsiderCaseStub`` allows, decided per case by
``vibesoar_policy.insider.read_level`` on the case's facts from the database (levels
``stub``, ``case`` and ``identity``): the SOC roles that read tickets, the owning team with
the topic ``insider``, ``auditor``, and a case role while it is named on the case or a step
of theirs is pending. Nobody else (``platform_admin``, ``employee``, ``approver``), and
nobody while no ``rbac`` version names ``insider_case``. A case whose subject link the
retention sweep deleted is left out.

**No path from a person, no oracle:** the route takes ``listTickets``' query, so the web can
send the list's query unchanged, but only the fields a stub carries can match:

- ``status``, ``state``, ``type`` (it must include ``insider_case`` when given),
  ``createdFrom`` and ``createdTo``, ``sort`` ``createdAt`` or ``state``, ``order``,
  ``cursor``, ``limit``;
- any other filter (``priority``, ``classification``, ``assignmentGroupId``,
  ``assigneeId``, ``requesterId``, ``parentId``, ``q``, ``tag``, ``excludeTag``,
  ``slaStatus``, ``involved``) or another sort gives an empty page. No person, text or
  tag ever selects a stub.

Work items tagged ``testing`` are left out unless ``includeTesting``, as in every list. A
stub is no read of the case: not audited (as ``getInsiderCaseStub``). The cases are read in
system scope, like every read of ``vibesoar_api.insider_cases`` (a SOC reader sees a stub of
a case above their clearance, as the single stub route shows it); nothing but the stub's
fields leaves.

``vibesoar_api.insider_cases`` is imported where it is used, never at module level: its
package loads its routes, which reach ``config``, ``activity``, ``portal`` and back into
``identity`` and ``tickets``. A module-level import here closed that cycle and crashed the
identity reconciler at start (``tests/tickets/test_import_order.py``).
"""

from datetime import datetime
from typing import Final

from pydantic import JsonValue
from sqlalchemy import ColumnElement, exists, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import pagination
from vibesoar_api.tickets.service import closed_work, open_work
from vibesoar_api.tickets.tagging import tagged_none
from vibesoar_contracts.enums import TicketSort, TicketStatusFilter, TicketType
from vibesoar_contracts.insider import TicketStub
from vibesoar_contracts.tickets import TicketQuery
from vibesoar_db.models import InsiderCaseRecord
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.rls import system_writes
from vibesoar_policy.insider import read_level

STUB_SORTS: Final = frozenset({TicketSort.CREATED_AT, TicketSort.STATE})
"""The sorts on a field the stub carries and the web lists by."""
BATCH: Final = 50
MAX_BATCHES: Final = 20
"""A request examines at most this many batches of cases."""


def matchable(query: TicketQuery) -> bool:
    """Whether ``query`` can match a stub at all: no filter or sort on a field the stub
    does not carry (the stricter reading of ``listTickets``' hidden-field rule)."""
    if query.type and TicketType.INSIDER_CASE not in query.type:
        return False
    if query.sort not in STUB_SORTS:
        return False
    return not (
        query.priority
        or query.classification
        or query.assignment_group_id
        or query.assignee_id is not None
        or query.requester_id is not None
        or query.parent_id is not None
        or query.q is not None
        or query.tag
        or query.exclude_tag
        or query.sla_status
        or query.involved is not None
    )


def _filters(query: TicketQuery) -> list[ColumnElement[bool]]:
    filters: list[ColumnElement[bool]] = [
        TicketRow.type == TicketType.INSIDER_CASE,
        exists().where(
            InsiderCaseRecord.ticket_id == TicketRow.id, InsiderCaseRecord.deleted_at.is_(None)
        ),
    ]
    if query.status is TicketStatusFilter.OPEN:
        filters.append(open_work())
    elif query.status is TicketStatusFilter.CLOSED:
        filters.append(closed_work())
    if query.state:
        filters.append(TicketRow.state.in_(query.state))
    if query.created_from is not None:
        filters.append(TicketRow.created_at >= query.created_from)
    if query.created_to is not None:
        filters.append(TicketRow.created_at <= query.created_to)
    if query.excluded_tags:
        filters.append(tagged_none(query.excluded_tags))
    return filters


async def _stub(
    session: AsyncSession, principal: Principal, case_id: str, now: datetime
) -> TicketStub | None:
    from vibesoar_api.insider_cases import records, views
    from vibesoar_api.insider_cases.service import STUB_LEVELS

    case = await records.load(session, case_id, now)
    if case is None or case.record.deleted_at is not None:
        return None
    if read_level(principal, case.resource(now)) not in STUB_LEVELS:
        return None
    return views.stub(case)


async def page(
    session: AsyncSession, principal: Principal, query: TicketQuery, now: datetime
) -> dict[str, JsonValue]:
    """A ``Page[TicketStub]`` as JSON in the query's order; ``total`` stays empty."""
    empty: dict[str, JsonValue] = {"items": [], "nextCursor": None, "total": None}
    position = pagination.decode_cursor(query.cursor, query.sort, query.order)
    if not matchable(query):
        return empty
    filters = _filters(query)
    found: list[tuple[TicketRow, TicketStub]] = []
    for _ in range(MAX_BATCHES):
        stmt = select(TicketRow).where(*filters)
        if position is not None:
            stmt = stmt.where(pagination.after(position))
        stmt = pagination.ordered(stmt, query.sort, query.order).limit(BATCH)
        async with system_writes(session):
            rows = list(await session.scalars(stmt))
        for row in rows:
            stub = await _stub(session, principal, row.id, now)
            if stub is not None:
                found.append((row, stub))
        if len(found) > query.limit or len(rows) < BATCH:
            break
        position = pagination.position_of(rows[-1], query.sort, query.order)
    shown = found[: query.limit]
    following = None
    if len(found) > query.limit and shown:
        last, _ = shown[-1]
        following = pagination.encode_cursor(pagination.position_of(last, query.sort, query.order))
    return {
        "items": [s.model_dump(mode="json", by_alias=True) for _, s in shown],
        "nextCursor": following,
        "total": None,
    }
