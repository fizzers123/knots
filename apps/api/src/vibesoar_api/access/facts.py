"""The ticket as the JIT policy sees it: who set its priority, assignment and reopening,
and which entities are linked to it and by whom.

The source is the outbox, which keeps the raw actor of every domain event (the activity
feed drops actors that are not in the directory cache). Activity notes without an outbox
event (seed data) count too, with their own actor.

- **Links** are entity references of events and system notes about the ticket. The first
  reference wins: whoever first linked the entity is its linker. JIT's own events never
  create links, so asking for access to a device does not link it.
- **Priority and assignment** come from ``ticket.created``, ``ticket.updated`` and
  ``ticket.assigned``. Without any such event the ticket's creator set them (``None``:
  KNOTS, for example a detection). If the history does not explain the current value,
  the facts are ``complete=False`` and auto-approval is refused.
- **Reopening**: the actor of the last transition out of ``resolved``.
"""

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.access.events import AGGREGATE as ACCESS_AGGREGATE
from vibesoar_api.access.events import VIA
from vibesoar_api.entities import resolve_entity_id
from vibesoar_contracts.enums import ActivityKind
from vibesoar_db.models import ActivityEntry, OutboxEvent
from vibesoar_db.models import Ticket as TicketRow
from vibesoar_policy.jit import EntityLink, JitTicket

_UNSET = object()


@dataclass(frozen=True)
class JitFacts:
    ticket: JitTicket
    complete: bool
    """False when the event history does not explain the current priority or assignee."""


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


async def ticket_events(session: AsyncSession, ticket_id: str) -> list[OutboxEvent]:
    return list(
        await session.scalars(
            select(OutboxEvent)
            .where(
                or_(
                    (OutboxEvent.aggregate_type == "ticket")
                    & (OutboxEvent.aggregate_id == ticket_id),
                    func.jsonb_extract_path_text(OutboxEvent.payload, "ticketId") == ticket_id,
                )
            )
            .order_by(OutboxEvent.id)
        )
    )


async def _canonical(session: AsyncSession, refs: set[str]) -> dict[str, str]:
    resolved: dict[str, str] = {}
    for ref in sorted(refs):
        canonical = await resolve_entity_id(session, ref)
        if canonical is not None:
            resolved[ref] = canonical
    return resolved


async def links(
    session: AsyncSession, ticket_id: str, events: list[OutboxEvent]
) -> tuple[EntityLink, ...]:
    own_events = {str(e.event_id) for e in events}
    found: list[tuple[datetime, int, str, str | None]] = []
    for event in events:
        if event.aggregate_type == ACCESS_AGGREGATE or event.event_type.startswith(
            f"{ACCESS_AGGREGATE}."
        ):
            continue
        ref = _text(event.payload.get("entityRef"))
        if ref:
            found.append((event.occurred_at, event.id, ref, event.actor_id))
    notes = await session.execute(
        select(
            ActivityEntry.created_at,
            ActivityEntry.entity_ref,
            ActivityEntry.actor_id,
            ActivityEntry.event_ref,
            ActivityEntry.via,
        ).where(
            ActivityEntry.ticket_id == ticket_id,
            ActivityEntry.kind == ActivityKind.SYSTEM,
            ActivityEntry.entity_ref.is_not(None),
        )
    )
    for created_at, ref, actor, event_ref, via in notes:
        counted_with_raw_actor_from_outbox = event_ref in own_events
        written_by_jit = via == VIA
        if counted_with_raw_actor_from_outbox or written_by_jit or ref is None:
            continue
        found.append((created_at, 0, ref, actor))
    found.sort(key=lambda f: (f[0], f[1]))
    canonical = await _canonical(session, {f[2] for f in found})
    linked: dict[str, str | None] = {}
    for _, _, ref, actor in found:
        entity_id = canonical.get(ref)
        if entity_id is not None and entity_id not in linked:
            linked[entity_id] = actor
    return tuple(EntityLink(entity_id=e, created_by=a) for e, a in linked.items())


async def jit_facts(session: AsyncSession, row: TicketRow) -> JitFacts:
    events = await ticket_events(session, row.id)
    priority_by: object = _UNSET
    priority_value: str | None = None
    assigned_by: object = _UNSET
    assignee_value: str | None = None
    reopened_by: str | None = None
    for event in events:
        if event.aggregate_type != "ticket" or event.aggregate_id != row.id:
            continue
        payload = event.payload
        if event.event_type == "ticket.created":
            priority_by, priority_value = event.actor_id, _text(payload.get("priority"))
            assigned_by, assignee_value = event.actor_id, _text(payload.get("assigneeId"))
        elif event.event_type == "ticket.updated" and "priority" in payload:
            priority_by, priority_value = event.actor_id, _text(payload.get("priority"))
        elif event.event_type == "ticket.assigned":
            assigned_by, assignee_value = event.actor_id, _text(payload.get("assigneeId"))
        elif event.event_type == "ticket.transitioned" and payload.get("fromState") == "resolved":
            reopened_by = event.actor_id

    complete = True
    if priority_by is _UNSET:
        priority_setter = row.created_by
    else:
        priority_setter = priority_by if isinstance(priority_by, str) else None
        complete = complete and priority_value == row.priority.value
    if assigned_by is _UNSET:
        assigner = row.created_by
    else:
        assigner = assigned_by if isinstance(assigned_by, str) else None
        complete = complete and assignee_value == row.assignee_id

    ticket = JitTicket(
        id=row.id,
        type=row.type,
        state=row.state,
        priority=row.priority,
        assignee_id=row.assignee_id,
        links=await links(session, row.id, events),
        priority_set_by=priority_setter,
        assigned_by=assigner,
        reopened_by=reopened_by,
    )
    return JitFacts(ticket=ticket, complete=complete)
