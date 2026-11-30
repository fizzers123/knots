"""Watching a ticket (KN-011): ``watchTicket`` and ``unwatchTicket``.

- Watching needs read access that does **not** come from watching it
  (``vibesoar_policy`` ``ticket.watch``), so a watch never bootstraps access. A caller
  who may not read the ticket gets 404; one who reads it but may not watch (``auditor``)
  gets 403.
- A caller who reads the ticket **only** as the parent incident of a breach they work
  (``breach_parent``, ADR 0028 PD7, AN-058) gets 403 ``breach_parent_read_only``: that read
  is read only, and a watch would send them the incident's notifications.
- Both refusals are ``service.may_watch``, the rule ``Ticket.mayWatch`` answers on every
  read (AN-063): the web offers Watch exactly where this route lets the caller watch.
- Unwatching needs no rule, only that the caller still reads the ticket (else 404, the
  ticket is never revealed). Removing one's own watch only narrows access.
- Both are idempotent. A change writes one ``ticket_watchers`` row (or deletes it) and
  emits exactly one event, which becomes one activity note and one audit record; a
  request that changes nothing emits nothing. The insert and the delete use
  ``RETURNING``, so two concurrent requests never emit two events.
- ``ticket_watchers`` is under row level security like its ticket (migration 0011).
"""

from datetime import datetime

from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.authz import authorize
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets import events
from vibesoar_api.tickets.mutations import ensure_caller
from vibesoar_api.tickets.service import may_watch, require_view
from vibesoar_contracts.enums import ErrorCode
from vibesoar_db.models import TicketWatcher
from vibesoar_policy import Action, TicketView

BREACH_PARENT_READ_ONLY = "breach_parent_read_only"
"""The 403 reason of a watch on a ticket read only as a breach's parent incident."""


async def watch(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> TicketView:
    """Start watching. Returns the view the caller has on the ticket."""
    ticket, view = await require_view(session, principal, ticket_id, now, requester_view=True)
    if principal.user_id in ticket.watcher_ids:
        return view
    authorize(principal, Action.TICKET_WATCH, ticket.resource, hide_existence=False)
    if not may_watch(principal, ticket):
        raise ApiError(
            403, ErrorCode.FORBIDDEN, "Not permitted", {"reason": BREACH_PARENT_READ_ONLY}
        )
    await ensure_caller(session, principal)
    added = await session.scalar(
        insert(TicketWatcher)
        .values(ticket_id=ticket.row.id, user_id=principal.user_id, created_at=now)
        .on_conflict_do_nothing()
        .returning(TicketWatcher.user_id)
    )
    if added is not None:
        events.emit_ticket_event(
            session,
            events.WATCHED,
            ticket.row.id,
            principal.user_id,
            {"verb": "started watching", "object": "this ticket", "watcherId": principal.user_id},
        )
        await session.flush()
    return view


async def unwatch(
    session: AsyncSession, principal: Principal, ticket_id: str, now: datetime
) -> TicketView:
    """Stop watching. Returns the view the caller had before."""
    ticket, view = await require_view(session, principal, ticket_id, now, requester_view=True)
    if principal.user_id not in ticket.watcher_ids:
        return view
    removed = await session.scalar(
        delete(TicketWatcher)
        .where(TicketWatcher.ticket_id == ticket.row.id, TicketWatcher.user_id == principal.user_id)
        .returning(TicketWatcher.user_id)
    )
    if removed is not None:
        events.emit_ticket_event(
            session,
            events.UNWATCHED,
            ticket.row.id,
            principal.user_id,
            {"verb": "stopped watching", "object": "this ticket", "watcherId": principal.user_id},
        )
        await session.flush()
    return view
