"""Reading signals under the policy and row level security (ADR 0013).

Order matters (NFR-04):

1. The caller needs a ``signal.read`` rule at all; ``platform_admin`` and ``employee``
   have none and get 403 (counts only, through ``getSourceStats``).
2. ``vibesoar.unlinked_signals`` is set for the transaction **explicitly, every time**:
   ``on`` only if ``may_read_unlinked_signals`` (a global ``signal.read`` rule and
   membership in a ``detection`` or ``ueba`` team, looked up in ``assignment_groups``, or
   SOC lead), otherwise empty. A value the connection may carry from elsewhere is
   overwritten, so nobody reads unlinked signals by setting the flag themselves.
3. PostgreSQL then hides signals above the caller's clearance and linked signals whose
   ticket the caller cannot see (RLS).
4. Each remaining signal passes ``can(signal.read)`` with its ticket's attributes
   (``signal_resource``), so a list shows exactly what ``getSignal`` would show.

Every ``cid`` signal returned, and every ``confidential`` one of a sensitive source (the
DLP gateway), gets a ``signal.read`` audit record (NFR-06), committed before the response
leaves.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy import ColumnElement, select, text, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.audit.reads import client_ip
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.signals.pagination import Position, decode_cursor, encode_cursor
from vibesoar_api.tickets import service as tickets
from vibesoar_audit.reads import SensitiveResource, read_event
from vibesoar_contracts.enums import Capability, Classification, ErrorCode, TicketType
from vibesoar_contracts.signals import Signal, SignalQuery
from vibesoar_db.models import AssignmentGroup
from vibesoar_db.models import Signal as SignalRow
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.rls import UNLINKED_SIGNALS
from vibesoar_policy import (
    Action,
    Reason,
    Resource,
    ResourceKind,
    can,
    may_read_unlinked_signals,
    signal_resource,
)
from vibesoar_policy.classification import rank

SCAN_BATCH = 200
MAX_SCANNED = 2000
"""A list request reads at most this many rows before it answers with what it has and a
cursor, so a caller who may see few signals cannot make one request scan the table."""

_SET_UNLINKED = text("SELECT set_config(:setting, :value, true)")


def not_found() -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, "Not found")


async def group_capabilities(session: AsyncSession, principal: Principal) -> dict[str, Capability]:
    """The capability of each of the caller's assignment groups (directory data)."""
    if not principal.group_ids:
        return {}
    rows = await session.execute(
        select(AssignmentGroup.id, AssignmentGroup.capability).where(
            AssignmentGroup.id.in_(sorted(principal.group_ids))
        )
    )
    return {str(group): Capability(capability) for group, capability in rows}


async def scope(session: AsyncSession, principal: Principal) -> bool:
    """Steps 1 and 2. Returns whether unlinked signals are readable."""
    decision = can(principal, Action.SIGNAL_READ, Resource(kind=ResourceKind.SIGNAL))
    if not decision and decision.reason is Reason.NO_RULE:
        raise ApiError(403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": decision.reason.value})
    allowed = may_read_unlinked_signals(principal, await group_capabilities(session, principal))
    await session.execute(
        _SET_UNLINKED, {"setting": UNLINKED_SIGNALS, "value": "on" if allowed else ""}
    )
    return allowed


def to_contract(row: SignalRow) -> Signal:
    return Signal(
        id=str(row.id),
        source_id=row.source_id,
        external_id=row.external_id,
        kind=row.kind,
        severity=row.severity,
        title=row.title,
        observed_at=row.observed_at,
        received_at=row.received_at,
        entity_refs=list(row.entity_refs),
        ticket_id=row.ticket_id,
        disposition=row.disposition,
        classification=row.classification,
        suppression_id=row.suppression_id,
    )


@dataclass(frozen=True)
class Readable:
    signal: Signal
    classification: Classification
    """The higher of the signal's and its ticket's classification."""


async def _ticket_resources(
    session: AsyncSession, ticket_ids: set[str], now: datetime
) -> dict[str, Resource]:
    """The policy resources of the signals' tickets. Never an insider case (ADR 0029 IR4,
    AN-022): a signal linked to one is read through ``vibesoar_api.insider_cases`` only,
    so here it is skipped like an unreadable one."""
    if not ticket_ids:
        return {}
    rows = list(
        await session.scalars(
            select(TicketRow).where(
                TicketRow.id.in_(ticket_ids), TicketRow.type != TicketType.INSIDER_CASE
            )
        )
    )
    return {t.model.id: t.resource for t in await tickets.hydrate(session, rows, now)}


async def readable(
    session: AsyncSession,
    principal: Principal,
    rows: Sequence[SignalRow],
    now: datetime,
    *,
    unlinked: bool,
) -> list[Readable]:
    """Step 4 for a batch of rows the database returned."""
    resources = await _ticket_resources(session, {r.ticket_id for r in rows if r.ticket_id}, now)
    result: list[Readable] = []
    for row in rows:
        ticket: Resource | None = None
        if row.ticket_id is not None:
            ticket = resources.get(row.ticket_id)
            if ticket is None:
                continue
        elif not unlinked:
            continue
        resource = signal_resource(str(row.id), row.classification, ticket)
        if can(principal, Action.SIGNAL_READ, resource):
            result.append(Readable(to_contract(row), resource.classification))
    return result


SENSITIVE_SOURCES = frozenset({"dlp-gateway"})
"""Sources whose ``confidential`` signals are audited on every read, like ``cid`` ones."""


def audited(item: Readable) -> bool:
    if rank(item.classification) >= rank(Classification.CID):
        return True
    return item.signal.source_id in SENSITIVE_SOURCES and rank(item.classification) >= rank(
        Classification.CONFIDENTIAL
    )


async def audit(
    session: AsyncSession, principal: Principal, request: Request, items: Sequence[Readable]
) -> None:
    """One ``signal.read`` audit record per audited signal returned (its id, source,
    ticket and classification, never its content). Committed before the response."""
    found = False
    for item in items:
        if not audited(item):
            continue
        details: dict[str, JsonValue] = {
            "classification": item.classification.value,
            "sourceId": item.signal.source_id,
        }
        if item.signal.ticket_id is not None:
            details["ticketId"] = item.signal.ticket_id
        session.add(
            read_event(
                resource_type=SensitiveResource.SIGNAL,
                resource_id=item.signal.id,
                actor_id=principal.user_id,
                source_ip=client_ip(request),
                details=details,
            )
        )
        found = True
    if found:
        await session.commit()


def filters(query: SignalQuery) -> list[ColumnElement[bool]]:
    found: list[ColumnElement[bool]] = []
    if query.source_id:
        found.append(SignalRow.source_id.in_(query.source_id))
    if query.kind:
        found.append(SignalRow.kind.in_(query.kind))
    if query.severity:
        found.append(SignalRow.severity.in_(query.severity))
    if query.disposition:
        found.append(SignalRow.disposition.in_(query.disposition))
    if query.suppression_id is not None:
        found.append(SignalRow.suppression_id == query.suppression_id)
    if query.ticket_id is not None:
        found.append(SignalRow.ticket_id == query.ticket_id)
    if query.received_from is not None:
        found.append(SignalRow.received_at >= query.received_from)
    if query.received_to is not None:
        found.append(SignalRow.received_at < query.received_to)
    return found


async def page(
    session: AsyncSession,
    principal: Principal,
    query: SignalQuery,
    now: datetime,
    request: Request,
) -> dict[str, JsonValue]:
    unlinked = await scope(session, principal)
    position = decode_cursor(query.cursor)
    conditions = filters(query)
    collected: list[Readable] = []
    following: Position | None = None
    scanned = 0
    while True:
        stmt = select(SignalRow).where(*conditions)
        if position is not None:
            stmt = stmt.where(
                tuple_(SignalRow.received_at, SignalRow.id)
                < tuple_(position.received_at, UUID(position.signal_id))
            )
        stmt = stmt.order_by(SignalRow.received_at.desc(), SignalRow.id.desc()).limit(SCAN_BATCH)
        rows = list(await session.scalars(stmt))
        scanned += len(rows)
        for item, row in _pair(
            await readable(session, principal, rows, now, unlinked=unlinked), rows
        ):
            collected.append(item)
            if len(collected) == query.limit:
                following = Position(row.received_at, str(row.id))
                break
        if following is not None or len(rows) < SCAN_BATCH:
            break
        position = Position(rows[-1].received_at, str(rows[-1].id))
        if scanned >= MAX_SCANNED:
            following = position
            break
    if following is not None and len(collected) == query.limit:
        more = await _has_more(session, conditions, following)
        following = following if more else None
    await audit(session, principal, request, collected)
    return {
        "items": [r.signal.model_dump(mode="json") for r in collected],
        "nextCursor": None if following is None else encode_cursor(following),
        "total": None,
    }


def _pair(items: list[Readable], rows: Sequence[SignalRow]) -> list[tuple[Readable, SignalRow]]:
    by_id = {str(r.id): r for r in rows}
    return [(item, by_id[item.signal.id]) for item in items]


async def _has_more(
    session: AsyncSession, conditions: Sequence[ColumnElement[bool]], after: Position
) -> bool:
    stmt = (
        select(SignalRow.id)
        .where(*conditions)
        .where(
            tuple_(SignalRow.received_at, SignalRow.id)
            < tuple_(after.received_at, UUID(after.signal_id))
        )
        .limit(1)
    )
    return (await session.scalar(stmt)) is not None


async def get(
    session: AsyncSession, principal: Principal, signal_id: str, now: datetime, request: Request
) -> Signal:
    unlinked = await scope(session, principal)
    row = await session.scalar(
        select(SignalRow)
        .where(SignalRow.id == UUID(signal_id))
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise not_found()
    found = await readable(session, principal, [row], now, unlinked=unlinked)
    if not found:
        raise not_found()
    await audit(session, principal, request, found)
    return found[0].signal
