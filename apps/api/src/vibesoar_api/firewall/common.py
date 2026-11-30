"""Access rules, errors, events and state changes shared by the firewall services.

Each mutation emits exactly one of the events below; ticket events carry ``ticketId``.
"""

from datetime import datetime
from typing import Final

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.firewall.gateway import GatewayError
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import sla
from vibesoar_api.tickets.service import LoadedTicket, require_readable
from vibesoar_contracts.enums import ErrorCode, Role, TicketType
from vibesoar_contracts.workflows import can_transition, workflow_for
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketSlaClock as ClockRow

FIREWALL_GROUP: Final = "network-security"
"""The assignment group that runs the firewalls (import, campaigns, default owner group)."""
VIA: Final = "firewall-policy"
VIA_LABEL: Final = "Firewall policy"

READ_ROLES = frozenset(
    {Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER, Role.APPROVER, Role.AUDITOR}
)
"""Roles that may read the rulebase. ``platform_admin`` alone sees no business data."""
OPERATOR_ROLES = frozenset({Role.ANALYST_L1, Role.ANALYST_L2, Role.INCIDENT_RESPONDER})

RULEBASE_IMPORTED: Final = "firewall.rulebase_imported"
CHANGE_PUSHED: Final = "firewall.change_pushed"
CHANGE_PUSH_FAILED: Final = "firewall.change_push_failed"
CHANGE_VERIFIED: Final = "firewall.change_verified"
CHANGE_VERIFICATION_FAILED: Final = "firewall.change_verification_failed"
RECERTIFICATION_APPLIED: Final = "firewall.recertification_applied"


def forbidden(reason: str, message: str = "Not permitted") -> ApiError:
    return ApiError(403, ErrorCode.FORBIDDEN, message, {"reason": reason})


def conflict(reason: str, message: str, **details: JsonValue) -> ApiError:
    return ApiError(409, ErrorCode.CONFLICT, message, {"reason": reason, **details})


def invalid(field: str, message: str, reason: str | None = None) -> ApiError:
    details: dict[str, JsonValue] = {"field": field}
    if reason is not None:
        details["reason"] = reason
    return ApiError(422, ErrorCode.VALIDATION_FAILED, message, details)


def not_found(what: str) -> ApiError:
    return ApiError(404, ErrorCode.NOT_FOUND, f"{what} not found")


def gateway_failure(error: GatewayError) -> ApiError:
    if error.retryable:
        return ApiError(503, ErrorCode.CONNECTOR_UNAVAILABLE, error.message)
    return conflict("connector_refused", error.message)


def require_reader(principal: Principal) -> None:
    if not principal.roles & READ_ROLES:
        raise forbidden("no_rule")


def require_operator(principal: Principal) -> None:
    """Import and campaigns: an analyst of the firewall group."""
    if not principal.roles & OPERATOR_ROLES:
        raise forbidden("no_rule")
    if FIREWALL_GROUP not in principal.group_ids:
        raise forbidden("out_of_scope", "Only the firewall team may do this")


async def require_ticket(
    session: AsyncSession,
    principal: Principal,
    ticket_id: str,
    ticket_type: TicketType,
    now: datetime,
    *,
    for_update: bool = False,
) -> LoadedTicket:
    """A readable ticket of ``ticket_type``; any other ticket answers 404."""
    ticket = await require_readable(session, principal, ticket_id, now, for_update=for_update)
    if ticket.model.type is not ticket_type:
        raise not_found("Firewall ticket")
    return ticket


async def move(session: AsyncSession, row: TicketRow, to_state: str, now: datetime) -> list[str]:
    """Move a ticket along its workflow and stop the clocks the new state meets."""
    if not can_transition(row.type, row.state, to_state):
        raise conflict("invalid_state", f"Cannot move from {row.state} to {to_state}")
    row.state = to_state
    row.updated_at = now
    initial = workflow_for(row.type).initial_state
    met: list[str] = []
    clocks = await session.scalars(
        select(ClockRow).where(ClockRow.ticket_id == row.id, ClockRow.met_at.is_(None))
    )
    for clock in clocks:
        if sla.stops_clock(clock.name, to_state, initial):
            clock.met_at = now
            clock.breached = now > clock.due_at
            met.append(clock.name)
    return sorted(met)


def emit_ticket_event(
    session: AsyncSession,
    event_type: str,
    ticket_id: str,
    actor_id: str,
    payload: dict[str, JsonValue],
) -> None:
    emit(
        session,
        event_type=event_type,
        aggregate_type="ticket",
        aggregate_id=ticket_id,
        actor_id=actor_id,
        payload={"ticketId": ticket_id, "via": VIA, "viaLabel": VIA_LABEL, **payload},
    )
