"""Ticket state changes the identity module makes as part of its own actions.

Submitting an access request moves its ticket from ``open`` to ``waiting_for_approval``
inside the identity event (one event per mutation). Approvals always go through
``decideTicket`` (four-eyes, VS-011). The reconciler moves fully provisioned requests
from ``approved`` to ``implemented`` and emits ``ticket.transitioned`` with KNOTS as
the actor. Every move is checked against the workflow and stops the SLA clocks the new
state meets, like the ticketing core does.
"""

from datetime import datetime

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.events import emit
from vibesoar_api.tickets import events as ticket_events
from vibesoar_api.tickets.sla import stops_clock
from vibesoar_contracts.workflows import can_transition, workflow_for
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_db.models import TicketSlaClock as ClockRow


class WorkflowError(Exception):
    pass


async def move(session: AsyncSession, row: TicketRow, path: list[str], now: datetime) -> list[str]:
    """Walk ``row`` through ``path`` (each step a legal transition). Returns met clocks."""
    initial = workflow_for(row.type).initial_state
    current = row.state
    for state in path:
        if not can_transition(row.type, current, state):
            msg = f"{row.type.value}: {current} -> {state} is not a transition"
            raise WorkflowError(msg)
        current = state
    met: list[str] = []
    clocks = await session.scalars(
        select(ClockRow).where(ClockRow.ticket_id == row.id, ClockRow.met_at.is_(None))
    )
    for clock in clocks:
        if any(stops_clock(clock.name, state, initial) for state in path):
            clock.met_at = now
            clock.breached = now > clock.due_at
            met.append(clock.name)
    row.state = current
    row.updated_at = now
    return sorted(met)


async def system_transition(
    session: AsyncSession, row: TicketRow, to_state: str, now: datetime
) -> None:
    """KNOTS moves a ticket, for example ``approved -> implemented``. One event."""
    from_state = row.state
    met = await move(session, row, [to_state], now)
    payload: dict[str, JsonValue] = {
        "ticketId": row.id,
        "fromState": from_state,
        "toState": to_state,
        "slaMet": list(met),
    }
    emit(
        session,
        event_type=ticket_events.TRANSITIONED,
        aggregate_type=ticket_events.AGGREGATE,
        aggregate_id=row.id,
        actor_id=None,
        payload=payload,
    )
