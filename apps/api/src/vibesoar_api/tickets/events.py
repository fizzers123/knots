"""Domain events of the ticketing core. Exactly one per mutation (outbox, ``kernel.events``).

Payloads follow the activity writer's keys (``ticketId``, ``verb``, ``object``,
``fromState``, ``toState``, ``assigneeId``, ``fields``). They never hold free text of a
``cid`` ticket: titles, descriptions and notes are referenced by hash instead.
"""

import hashlib
from typing import Final

from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.events import emit
from vibesoar_contracts.enums import Classification

AGGREGATE: Final = "ticket"

CREATED: Final = "ticket.created"
UPDATED: Final = "ticket.updated"
TRANSITIONED: Final = "ticket.transitioned"
ASSIGNED: Final = "ticket.assigned"
DECIDED: Final = "ticket.decided"
WATCHED: Final = "ticket.watched"
UNWATCHED: Final = "ticket.unwatched"


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def note_fields(note_md: str, classification: Classification) -> dict[str, JsonValue]:
    """A note travels in the event, except on ``cid`` tickets, where only its hash does."""
    if not note_md:
        return {}
    if classification is Classification.CID:
        return {"noteSha256": sha256(note_md)}
    return {"noteMd": note_md}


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
        aggregate_type=AGGREGATE,
        aggregate_id=ticket_id,
        actor_id=actor_id,
        payload={"ticketId": ticket_id, **payload},
    )
