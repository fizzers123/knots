"""Keyset pagination for ticket lists: every ``TicketSort`` with the ID as tie breaker.

A position is ``(sort key, id)`` of a ticket; the next page starts strictly after it in
the list's order. ``updatedAt``, ``dueAt``, ``assigneeId`` and ``slaDueAt`` may be null:
nulls come last in both directions, ordered by ID among themselves. ``slaDueAt`` is the
earliest due time of the ticket's open SLA clocks (``met_at`` null), computed in SQL
from ``ticket_sla_clocks`` (primary key ``(ticket_id, name)``) and in Python from the
same rows, so the cursor and the order agree. ``title``, ``type``,
``assignmentGroupId`` and ``assigneeId`` order bytewise (collation ``C``); for ``title``
the cursor holds the title of the last ticket returned, which the caller was just shown.
The priority key is ``priority_rank()`` (critical = 4 ... low = 1), the expression of the
index ``ix_tickets_priority_rank_id``.

The cursor is opaque base64 JSON holding the sort, the order, the key and the ID of the
**last ticket returned** to the caller, so it never carries anything the caller has not
just been shown. A tampered cursor only moves the start of the page: every row still
passes row level security and the read policy. A cursor of another sort or order, or one
that was not issued here, answers 422.
"""

import base64
import binascii
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import (
    ColumnElement,
    Integer,
    Select,
    String,
    and_,
    cast,
    func,
    or_,
    select,
    tuple_,
)

from vibesoar_api.kernel.errors import ApiError
from vibesoar_contracts.enums import ErrorCode, Priority, SortOrder, TicketSort
from vibesoar_contracts.ids import Slug, TicketId, UserId
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketSlaClock as ClockRow

PRIORITY_RANK: Final[dict[Priority, int]] = {
    Priority.CRITICAL: 4,
    Priority.HIGH: 3,
    Priority.MEDIUM: 2,
    Priority.LOW: 1,
}
"""Mirrors ``priority_rank()`` of migration 0011."""

NULLABLE: Final = frozenset(
    {TicketSort.UPDATED_AT, TicketSort.DUE_AT, TicketSort.ASSIGNEE_ID, TicketSort.SLA_DUE_AT}
)
TEXT_KEYS: Final = frozenset(
    {
        TicketSort.STATE,
        TicketSort.ID,
        TicketSort.TYPE,
        TicketSort.ASSIGNMENT_GROUP_ID,
        TicketSort.ASSIGNEE_ID,
    }
)
"""Sorts whose key is an identifier-like string (cursor field ``v``)."""

SORT_FIELD: Final[dict[TicketSort, str]] = {
    **{s: s.value for s in TicketSort},
    TicketSort.SLA_DUE_AT: "sla",
}
"""JSON name of the ticket field each sort orders by (for field visibility checks)."""

type Key = datetime | int | str | None


@dataclass(frozen=True)
class Position:
    sort: TicketSort
    order: SortOrder
    key: Key
    ticket_id: str


type KeyColumn = (
    ColumnElement[datetime]
    | ColumnElement[datetime | None]
    | ColumnElement[int]
    | ColumnElement[str]
    | ColumnElement[str | None]
)


def next_sla_due() -> ColumnElement[datetime]:
    """The earliest due time of the ticket's open SLA clocks (SQL null without one)."""
    return (
        select(func.min(ClockRow.due_at))
        .where(ClockRow.ticket_id == TicketRow.id, ClockRow.met_at.is_(None))
        .correlate(TicketRow)
        .scalar_subquery()
    )


BYTE_ORDER = "C"
"""The byte order collation: text keys sort the same whatever the database's locale."""


def key_expression(sort: TicketSort) -> KeyColumn:
    match sort:
        case TicketSort.PRIORITY:
            return func.priority_rank(cast(TicketRow.priority, String), type_=Integer)
        case TicketSort.CREATED_AT:
            return TicketRow.created_at.expression
        case TicketSort.UPDATED_AT:
            return TicketRow.updated_at.expression
        case TicketSort.DUE_AT:
            return TicketRow.due_at.expression
        case TicketSort.STATE:
            return TicketRow.state.expression
        case TicketSort.ID:
            return TicketRow.id.expression
        case TicketSort.TITLE:
            return TicketRow.title.collate(BYTE_ORDER)
        case TicketSort.TYPE:
            return cast(TicketRow.type, String).collate(BYTE_ORDER)
        case TicketSort.ASSIGNMENT_GROUP_ID:
            return TicketRow.assignment_group_id.collate(BYTE_ORDER)
        case TicketSort.ASSIGNEE_ID:
            return TicketRow.assignee_id.collate(BYTE_ORDER)
        case TicketSort.SLA_DUE_AT:
            return next_sla_due()


def key_of(row: TicketRow, sort: TicketSort, sla_due: datetime | None = None) -> Key:
    """``sla_due``: the ticket's next open SLA deadline (``slaDueAt``), from its clocks."""
    match sort:
        case TicketSort.PRIORITY:
            return PRIORITY_RANK[row.priority]
        case TicketSort.CREATED_AT:
            return row.created_at
        case TicketSort.UPDATED_AT:
            return row.updated_at
        case TicketSort.DUE_AT:
            return row.due_at
        case TicketSort.STATE:
            return row.state
        case TicketSort.ID:
            return row.id
        case TicketSort.TITLE:
            return row.title
        case TicketSort.TYPE:
            return row.type.value
        case TicketSort.ASSIGNMENT_GROUP_ID:
            return row.assignment_group_id
        case TicketSort.ASSIGNEE_ID:
            return row.assignee_id
        case TicketSort.SLA_DUE_AT:
            return sla_due


def position_of(
    row: TicketRow, sort: TicketSort, order: SortOrder, sla_due: datetime | None = None
) -> Position:
    return Position(sort=sort, order=order, key=key_of(row, sort, sla_due), ticket_id=row.id)


def ordered(stmt: Select[TicketRow], sort: TicketSort, order: SortOrder) -> Select[TicketRow]:
    """``stmt`` in the list's order: the sort key (nulls last), then the ID."""
    key = key_expression(sort)
    descending = order is SortOrder.DESC
    first = key.desc() if descending else key.asc()
    if sort in NULLABLE:
        first = first.nulls_last()
    return stmt.order_by(first, TicketRow.id.desc() if descending else TicketRow.id.asc())


def after(position: Position) -> ColumnElement[bool]:
    """Rows strictly after ``position`` in its order (nulls last). Only null keys follow a
    null key; among them the ID decides."""
    key = key_expression(position.sort)
    descending = position.order is SortOrder.DESC
    if position.key is None:
        beyond_id = (
            TicketRow.id < position.ticket_id if descending else TicketRow.id > position.ticket_id
        )
        return and_(key.is_(None), beyond_id)
    pair = tuple_(key, TicketRow.id)
    cursor = tuple_(position.key, position.ticket_id)
    beyond = pair < cursor if descending else pair > cursor
    if position.sort in NULLABLE:
        return or_(beyond, key.is_(None))
    return beyond


class _Cursor(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=False)

    s: TicketSort
    o: SortOrder
    i: TicketId
    t: AwareDatetime | None = None
    n: int | None = Field(default=None, ge=1, le=4)
    v: Slug | TicketId | UserId | None = None
    w: str | None = Field(default=None, min_length=1, max_length=300)
    """A title (``title`` sort)."""


def _invalid() -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, "Invalid cursor", {"field": "cursor"})


def encode_cursor(position: Position) -> str:
    fields: dict[str, object] = {"s": position.sort, "o": position.order, "i": position.ticket_id}
    match position.key:
        case datetime():
            fields["t"] = position.key
        case int():
            fields["n"] = position.key
        case str() if position.sort is TicketSort.TITLE:
            fields["w"] = position.key
        case str():
            fields["v"] = position.key
        case None:
            pass
    raw = _Cursor.model_validate(fields).model_dump_json(exclude_none=True)
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def _key(parsed: _Cursor) -> Key:
    sort = parsed.s
    if sort is not TicketSort.TITLE and parsed.w is not None:
        raise _invalid()
    if sort is TicketSort.PRIORITY:
        if parsed.n is None or parsed.t is not None or parsed.v is not None:
            raise _invalid()
        return parsed.n
    if sort is TicketSort.TITLE:
        if parsed.w is None or parsed.t is not None or parsed.n is not None or parsed.v:
            raise _invalid()
        return parsed.w
    if sort in TEXT_KEYS:
        if parsed.t is not None or parsed.n is not None:
            raise _invalid()
        if parsed.v is None and sort not in NULLABLE:
            raise _invalid()
        if sort is TicketSort.ID and parsed.v != parsed.i:
            raise _invalid()
        return parsed.v
    if parsed.n is not None or parsed.v is not None:
        raise _invalid()
    if parsed.t is None and sort not in NULLABLE:
        raise _invalid()
    return parsed.t


def decode_cursor(cursor: str | None, sort: TicketSort, order: SortOrder) -> Position | None:
    """``None`` for the first page. A cursor not issued here, or issued for another sort
    or order, answers 422."""
    if cursor is None:
        return None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        parsed = _Cursor.model_validate_json(base64.urlsafe_b64decode(padded.encode()))
    except (ValueError, binascii.Error, ValidationError):
        raise _invalid() from None
    if parsed.s is not sort or parsed.o is not order:
        raise _invalid()
    return Position(sort=sort, order=order, key=_key(parsed), ticket_id=parsed.i)
