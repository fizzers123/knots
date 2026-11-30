"""Shift handovers: the SOC's notes at the end of a shift, acknowledged by the next shift.

Rules (``vibesoar_policy``, ``shift_handover.*``): analysts write, read and acknowledge
the handovers of their own teams, SOC leads those of every team, auditors read them. The
author never acknowledges their own handover, and a handover is acknowledged once (the
database enforces both as well). ``shift_handovers`` has no row level security, so every
read is checked here per team, and the open items a reader cannot read are left out.

Open cases are picked automatically when the handover is written: the team's open work
items (not in a closed state of their workflow) that are ``high`` or ``critical``, or
whose SLA is breached or due within ``SLA_AT_RISK`` after the end of the shift.

Events (aggregate ``shift_handover``, no ticket): ``shift_handover.created`` and
``shift_handover.acknowledged``, one audit record each. They belong to no work item, so
they get no activity entry.
"""

import base64
import binascii
import json
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from pydantic import AwareDatetime, BaseModel, ConfigDict, JsonValue, ValidationError
from sqlalchemy import ColumnElement, or_, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.enums import ErrorCode, Priority
from vibesoar_contracts.ids import Uuid
from vibesoar_contracts.shifts import (
    MAX_ITEMS,
    HandoverItem,
    HandoverItemKind,
    ShiftHandover,
    ShiftHandoverCreate,
    ShiftHandoverQuery,
)
from vibesoar_contracts.workflows import is_closed_state
from vibesoar_db.models import AssignmentGroup as GroupRow
from vibesoar_db.models import ShiftHandover as HandoverRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketSlaClock as ClockRow
from vibesoar_markdown import render
from vibesoar_policy import ACKNOWLEDGED, Action, Reason, Resource, ResourceKind, can

AGGREGATE = "shift_handover"
CREATED = "shift_handover.created"
ACKNOWLEDGED_EVENT = "shift_handover.acknowledged"
SLA_AT_RISK = timedelta(hours=4)
MAX_SHIFT = timedelta(hours=24)
URGENT = (Priority.HIGH, Priority.CRITICAL)


def _invalid(field: str, message: str) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, message, {"field": field})


def not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Shift handover not found")


def resource(row: HandoverRow | None = None, *, team: str | None = None) -> Resource:
    """The policy view of a handover: its team as assignment group, the author as creator."""
    if row is None:
        return Resource(kind=ResourceKind.SHIFT_HANDOVER, assignment_group_id=team)
    return Resource(
        kind=ResourceKind.SHIFT_HANDOVER,
        id=str(row.id),
        assignment_group_id=row.team_id,
        creator_id=row.author_id,
        state=ACKNOWLEDGED if row.acknowledged_by is not None else None,
    )


class _Cursor(BaseModel):
    """A page's position, newest first: ``shiftEnd`` descending, then ``id`` descending."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    e: AwareDatetime
    i: Uuid


def _encode(row: HandoverRow) -> str:
    raw = json.dumps({"e": row.shift_end.isoformat(), "i": str(row.id)})
    return base64.urlsafe_b64encode(raw.encode()).decode().rstrip("=")


def _decode(cursor: str | None) -> _Cursor | None:
    if cursor is None:
        return None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        return _Cursor.model_validate_json(base64.urlsafe_b64decode(padded.encode()))
    except (ValueError, binascii.Error, ValidationError):
        raise _invalid("cursor", "Invalid cursor") from None


def _items(row: HandoverRow) -> list[HandoverItem]:
    return [HandoverItem.model_validate(item) for item in row.open_items]


async def _readable_ids(
    session: AsyncSession, principal: Principal, ticket_ids: Sequence[str], now: datetime
) -> set[str]:
    """The tickets among ``ticket_ids`` the caller may read (row level security and
    ``ticket.read``)."""
    if not ticket_ids:
        return set()
    found, _ = await tickets.scan(session, principal, [TicketRow.id.in_(list(ticket_ids))], now)
    return {t.row.id for t in found}


def to_contract(row: HandoverRow, readable: set[str] | None = None) -> ShiftHandover:
    items = _items(row)
    if readable is not None:
        items = [i for i in items if i.ticket_id in readable]
    return ShiftHandover(
        id=str(row.id),
        team=row.team_id,
        shift_start=row.shift_start,
        shift_end=row.shift_end,
        author=row.author_id,
        notes_md=row.notes_md,
        html=render(row.notes_md),
        open_items=items,
        acknowledged_by=row.acknowledged_by,
        acknowledged_at=row.acknowledged_at,
        created_at=row.created_at,
    )


async def serialize(
    session: AsyncSession, principal: Principal, rows: Sequence[HandoverRow], now: datetime
) -> list[ShiftHandover]:
    ids = sorted({i.ticket_id for row in rows for i in _items(row)})
    readable = await _readable_ids(session, principal, ids, now)
    return [to_contract(row, readable) for row in rows]


@dataclass(frozen=True)
class HandoverPage:
    items: list[ShiftHandover]
    next_cursor: str | None


async def list_handovers(
    session: AsyncSession, principal: Principal, query: ShiftHandoverQuery, now: datetime
) -> HandoverPage:
    """Handovers of the teams the caller may read, newest shift first."""
    decision = can(principal, Action.SHIFT_HANDOVER_READ, resource())
    if decision.reason is Reason.NO_RULE:
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": decision.reason.value})
    every_team = bool(decision)
    teams = sorted(
        g
        for g in principal.group_ids
        if can(principal, Action.SHIFT_HANDOVER_READ, resource(team=g))
    )
    filters: list[ColumnElement[bool]] = []
    if query.team is not None:
        if not every_team and query.team not in teams:
            return HandoverPage(items=[], next_cursor=None)
        filters.append(HandoverRow.team_id == query.team)
    elif not every_team:
        filters.append(HandoverRow.team_id.in_(teams))
    after = _decode(query.cursor)
    if after is not None:
        filters.append(
            tuple_(HandoverRow.shift_end, HandoverRow.id) < tuple_(after.e, uuid.UUID(after.i))
        )
    rows = list(
        await session.scalars(
            select(HandoverRow)
            .where(*filters)
            .order_by(HandoverRow.shift_end.desc(), HandoverRow.id.desc())
            .limit(query.limit + 1)
        )
    )
    more = len(rows) > query.limit
    rows = rows[: query.limit]
    return HandoverPage(
        items=await serialize(session, principal, rows, now),
        next_cursor=_encode(rows[-1]) if more and rows else None,
    )


def _at_risk(ticket: LoadedTicket, shift_end: datetime) -> list[str]:
    """Names of the ticket's SLA clocks that are breached or due soon after the shift."""
    return sorted(
        clock.name
        for clock in ticket.model.sla
        if clock.met_at is None and (clock.breached or clock.due_at <= shift_end + SLA_AT_RISK)
    )


def _note(ticket: LoadedTicket, at_risk: list[str]) -> str:
    """A short note without ticket content: priority, state and the clocks at risk."""
    parts = [ticket.row.priority.value, ticket.model.state.replace("_", " ")]
    if at_risk:
        parts.append("SLA at risk: " + ", ".join(at_risk))
    return "; ".join(parts)[:500]


async def open_cases(
    session: AsyncSession, principal: Principal, team: str, shift_end: datetime, now: datetime
) -> list[HandoverItem]:
    """The team's open, high or critical, or SLA-at-risk work items the author can read."""
    urgent_or_clocked = or_(
        TicketRow.priority.in_(URGENT),
        TicketRow.id.in_(
            select(ClockRow.ticket_id).where(
                ClockRow.met_at.is_(None),
                or_(ClockRow.breached.is_(True), ClockRow.due_at <= shift_end + SLA_AT_RISK),
            )
        ),
    )
    found, _ = await tickets.scan(
        session,
        principal,
        [TicketRow.assignment_group_id == team, urgent_or_clocked],
        now,
        check=lambda t: not is_closed_state(t.row.type, t.row.state),
    )
    picked: list[HandoverItem] = []
    for ticket in found:
        at_risk = _at_risk(ticket, shift_end)
        if ticket.model.priority in URGENT or at_risk:
            picked.append(
                HandoverItem(
                    ticket_id=ticket.row.id,
                    kind=HandoverItemKind.OPEN_CASE,
                    note=_note(ticket, at_risk),
                )
            )
    return picked


async def create(
    session: AsyncSession, principal: Principal, body: ShiftHandoverCreate, now: datetime
) -> HandoverRow:
    authorize(
        principal,
        Action.SHIFT_HANDOVER_CREATE,
        Resource(
            kind=ResourceKind.SHIFT_HANDOVER,
            assignment_group_id=body.team,
            creator_id=principal.user_id,
        ),
    )
    if await session.scalar(select(GroupRow.id).where(GroupRow.id == body.team)) is None:
        raise _invalid("team", "Unknown team")
    if body.shift_start > now:
        raise _invalid("shiftStart", "The shift has not started yet")
    if body.shift_end - body.shift_start > MAX_SHIFT:
        raise _invalid("shiftEnd", "A shift lasts at most 24 hours")
    manual = list(body.open_items)
    readable = await _readable_ids(session, principal, [i.ticket_id for i in manual], now)
    if any(i.ticket_id not in readable for i in manual):
        raise _invalid("openItems", "Unknown work item")
    keys = {(i.ticket_id, i.kind) for i in manual}
    auto = [
        i
        for i in await open_cases(session, principal, body.team, body.shift_end, now)
        if (i.ticket_id, i.kind) not in keys
    ]
    items = (manual + auto)[:MAX_ITEMS]
    await ensure_caller(session, principal)
    row = HandoverRow(
        id=uuid.uuid4(),
        team_id=body.team,
        shift_start=body.shift_start,
        shift_end=body.shift_end,
        author_id=principal.user_id,
        notes_md=body.notes_md,
        open_items=[i.model_dump(mode="json", by_alias=True) for i in items],
        created_at=now,
    )
    session.add(row)
    await session.flush()
    payload: dict[str, JsonValue] = {
        "team": body.team,
        "shiftStart": body.shift_start.isoformat(),
        "shiftEnd": body.shift_end.isoformat(),
        "openItemCount": len(items),
        "autoPickedCount": len([i for i in items if i in auto]),
        "ticketIds": [str(t) for t in sorted({i.ticket_id for i in items})],
    }
    emit(
        session,
        event_type=CREATED,
        aggregate_type=AGGREGATE,
        aggregate_id=str(row.id),
        actor_id=principal.user_id,
        payload=payload,
    )
    await session.flush()
    return row


async def acknowledge(
    session: AsyncSession, principal: Principal, handover_id: str, now: datetime
) -> HandoverRow:
    row = await session.scalar(
        select(HandoverRow)
        .where(HandoverRow.id == uuid.UUID(handover_id))
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None or not can(principal, Action.SHIFT_HANDOVER_READ, resource(row)):
        raise not_found()
    decision = can(principal, Action.SHIFT_HANDOVER_ACKNOWLEDGE, resource(row))
    if not decision:
        if decision.reason is Reason.ALREADY_DECIDED:
            raise ApiError(
                409,
                ErrorCode.CONFLICT,
                "The handover is acknowledged already",
                {"reason": "already_acknowledged", "acknowledgedBy": row.acknowledged_by},
            )
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": decision.reason.value})
    await ensure_caller(session, principal)
    row.acknowledged_by = principal.user_id
    row.acknowledged_at = now
    emit(
        session,
        event_type=ACKNOWLEDGED_EVENT,
        aggregate_type=AGGREGATE,
        aggregate_id=str(row.id),
        actor_id=principal.user_id,
        payload={"team": row.team_id, "author": row.author_id, "acknowledgedAt": now.isoformat()},
    )
    await session.flush()
    return row
