"""Security exception details: a time-limited risk acceptance.

``exception_details`` holds the risk owner, the risk statement, compensating controls,
the expiry (at most 12 months after approval, or after the request while not approved),
the reminder (always 30 days before expiry) and the work items it covers. The expiry is
also the ticket's ``dueAt``. The worker job ``vibesoar.exceptions.sweep`` writes the
reminder note and expires the exception (``active -> expired``), which reopens what it
covered.

Rules on top of the contract model:

- The first update records the details: it must name the risk owner, the risk statement,
  the compensating controls and the expiry (409 ``details_missing`` otherwise).
- Rejected, expired and revoked exceptions are final (409).
- Once approved (``approved``, ``active``) the accepted risk is fixed: only the risk owner
  may change, the expiry may only move earlier and covered work items may only be
  removed (409 ``approved_exception_locked``). A longer or wider acceptance is a new
  exception with its own approval.
- The expiry lies in the future, the risk owner is an active user and every covered work
  item is a vulnerability or finding the caller can read (422).

One ``security_exception.updated`` event per change; a change of nothing emits nothing.
"""

from datetime import datetime

from pydantic import JsonValue, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.findings.service import active_user
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import events
from vibesoar_api.tickets import service as tickets
from vibesoar_api.tickets.service import LoadedTicket
from vibesoar_contracts.enums import ErrorCode, TicketType
from vibesoar_contracts.ids import ticket_type_for_id
from vibesoar_contracts.ticket_details import (
    REMINDER_BEFORE,
    CompensatingControl,
    ExceptionDetails,
    ExceptionDetailsUpdate,
)
from vibesoar_contracts.workflows import is_closed_state
from vibesoar_db.models import ExceptionDetailsRow
from vibesoar_policy import Action, TicketView, ticket_view

UPDATED = "security_exception.updated"
APPROVED_STATES = frozenset({"approved", "active"})
COVERABLE_TYPES = frozenset({TicketType.VULNERABILITY, TicketType.FINDING})
REQUIRED = ("riskOwnerId", "riskStatement", "compensatingControls", "expiresAt")
FIELD_LABELS = {
    "riskOwnerId": "risk owner",
    "riskStatement": "risk statement",
    "compensatingControls": "compensating controls",
    "expiresAt": "expiry",
    "coveredTicketIds": "covered work items",
}


def _invalid(field: str, message: str) -> ApiError:
    return ApiError(422, ErrorCode.VALIDATION_FAILED, message, {"field": field})


def _conflict(message: str, reason: str, **details: JsonValue) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason, **details})


async def load_exception(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    now: datetime,
    *,
    for_update: bool = False,
) -> LoadedTicket:
    """The exception, or 404 (no exception, hidden, requester view only, masked only)."""
    if ticket_type_for_id(ticket_id) is not TicketType.SECURITY_EXCEPTION:
        raise tickets.not_found()
    ticket = await tickets.require_readable(
        session, principal, ticket_id, now, for_update=for_update, unmasked=True
    )
    if ticket_view(principal, ticket.resource) is not TicketView.FULL:
        raise tickets.not_found()
    return ticket


def to_contract(row: ExceptionDetailsRow) -> ExceptionDetails:
    return ExceptionDetails(
        ticket_id=row.ticket_id,
        risk_owner_id=row.risk_owner_id,
        risk_statement=row.risk_statement,
        compensating_controls=[
            CompensatingControl.model_validate(c) for c in row.compensating_controls
        ],
        requested_at=row.requested_at,
        approved_at=row.approved_at,
        expires_at=row.expires_at,
        reminder_at=row.reminder_at,
        covered_ticket_ids=list(row.covered_ticket_ids),
    )


async def _details(
    session: AsyncSession, ticket_id: str, *, for_update: bool = False
) -> ExceptionDetailsRow | None:
    stmt = (
        select(ExceptionDetailsRow)
        .where(ExceptionDetailsRow.ticket_id == ticket_id)
        .execution_options(populate_existing=True)
    )
    if for_update:
        stmt = stmt.with_for_update()
    return await session.scalar(stmt)


async def get(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> tuple[LoadedTicket, ExceptionDetails]:
    ticket = await load_exception(session, principal, ticket_id, now)
    row = await _details(session, ticket_id)
    if row is None:
        raise ApiError(404, ErrorCode.NOT_FOUND, "The exception has no details yet")
    return ticket, to_contract(row)


def _changes(current: ExceptionDetails | None, body: ExceptionDetailsUpdate) -> dict[str, object]:
    """Fields of ``body`` that differ from ``current``, by JSON name."""
    proposed: dict[str, object] = {
        "riskOwnerId": body.risk_owner_id,
        "riskStatement": body.risk_statement,
        "compensatingControls": body.compensating_controls,
        "expiresAt": body.expires_at,
        "coveredTicketIds": body.covered_ticket_ids,
    }
    existing: dict[str, object] = (
        {}
        if current is None
        else {
            "riskOwnerId": current.risk_owner_id,
            "riskStatement": current.risk_statement,
            "compensatingControls": current.compensating_controls,
            "expiresAt": current.expires_at,
            "coveredTicketIds": current.covered_ticket_ids,
        }
    )
    return {
        name: value
        for name, value in proposed.items()
        if value is not None and (current is None or existing[name] != value)
    }


def _check_locked(current: ExceptionDetails, changes: dict[str, object]) -> None:
    """After approval only the risk owner changes, the expiry moves earlier and covered
    work items are removed."""
    locked: list[str] = [n for n in ("riskStatement", "compensatingControls") if n in changes]
    expires = changes.get("expiresAt")
    if isinstance(expires, datetime) and expires > current.expires_at:
        locked.append("expiresAt")
    covered = changes.get("coveredTicketIds")
    if isinstance(covered, list) and not set(covered) <= set(current.covered_ticket_ids):
        locked.append("coveredTicketIds")
    if locked:
        raise _conflict(
            "An approved exception can only be narrowed; raise a new exception instead",
            "approved_exception_locked",
            fields=list(locked),
        )


async def _check_covered(
    session: AsyncSession, principal: Principal, ticket_ids: list[str], now: datetime
) -> None:
    for covered_id in ticket_ids:
        if ticket_type_for_id(covered_id) not in COVERABLE_TYPES:
            raise _invalid("coveredTicketIds", "An exception covers vulnerabilities and findings")
        covered = await tickets.load(session, covered_id, now)
        if covered is None or not tickets.readable(principal, covered):
            raise _invalid("coveredTicketIds", "Unknown work item")


async def update(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    body: ExceptionDetailsUpdate,
    now: datetime,
) -> ExceptionDetails:
    ticket = await load_exception(session, principal, ticket_id, now, for_update=True)
    authorize(principal, Action.TICKET_UPDATE, ticket.resource)
    state = ticket.row.state
    if is_closed_state(ticket.row.type, state):
        raise _conflict(
            "A rejected, expired or revoked exception cannot be changed",
            "exception_closed",
            state=state,
        )
    row = await _details(session, ticket_id, for_update=True)
    current = None if row is None else to_contract(row)
    changes = _changes(current, body)
    if current is None:
        missing = [name for name in REQUIRED if name not in changes]
        if missing:
            raise _conflict(
                "The first update names the risk owner, risk statement, compensating "
                "controls and expiry",
                "details_missing",
                fields=list(missing),
            )
    elif state in APPROVED_STATES:
        _check_locked(current, changes)
    if not changes:
        assert current is not None  # noqa: S101 no changes implies existing details
        return current

    owner = changes.get("riskOwnerId")
    if isinstance(owner, str) and not await active_user(session, owner):
        raise _invalid("riskOwnerId", "Unknown or inactive risk owner")
    expires = changes.get("expiresAt")
    if isinstance(expires, datetime) and expires <= now:
        raise _invalid("expiresAt", "The expiry must lie in the future")
    covered = changes.get("coveredTicketIds")
    if isinstance(covered, list):
        await _check_covered(session, principal, [str(c) for c in covered], now)

    base: dict[str, object] = (
        {"requestedAt": ticket.row.created_at, "approvedAt": None}
        if current is None
        else current.model_dump(by_alias=True)
    )
    merged = {**base, **changes, "ticketId": ticket_id}
    expiry = merged["expiresAt"]
    assert isinstance(expiry, datetime)  # noqa: S101 required above
    merged["reminderAt"] = expiry - REMINDER_BEFORE
    try:
        updated = ExceptionDetails.model_validate(merged)
    except ValidationError as error:
        first = error.errors()[0]
        message = str(first.get("ctx", {}).get("error", "Invalid exception details"))
        raise _invalid("expiresAt" if "month" in message else "body", message) from error

    if row is None:
        row = ExceptionDetailsRow(ticket_id=ticket_id)
        session.add(row)
    row.risk_owner_id = updated.risk_owner_id
    row.risk_statement = updated.risk_statement
    row.compensating_controls = [
        c.model_dump(mode="json", by_alias=True) for c in updated.compensating_controls
    ]
    row.requested_at = updated.requested_at
    row.approved_at = updated.approved_at
    row.expires_at = updated.expires_at
    row.reminder_at = updated.reminder_at
    row.covered_ticket_ids = list(updated.covered_ticket_ids)
    ticket.row.due_at = updated.expires_at
    ticket.row.updated_at = now

    fields = [name for name in FIELD_LABELS if name in changes]
    payload: dict[str, JsonValue] = {
        "verb": "recorded the exception:" if current is None else "updated the exception:",
        "object": ", ".join(FIELD_LABELS[f] for f in fields),
        "fields": list(fields),
        "detailsCreated": current is None,
        "riskOwnerId": updated.risk_owner_id,
        "expiresAt": updated.expires_at.isoformat(),
        "reminderAt": updated.reminder_at.isoformat(),
        "coveredTicketIds": list(updated.covered_ticket_ids),
    }
    events.emit_ticket_event(session, UPDATED, ticket_id, principal.user_id, payload)
    await session.flush()
    return updated
