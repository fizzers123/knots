"""Playbook outbox events. Idempotent: the event id is derived from the run and a name.

``advance`` may run any number of times for one run (queue redelivery, polling), but each
playbook fact (started, condition evaluated, paused at a step, completed, ...) is written
once. Payloads use the activity consumer's keys (``ticketId``, ``verb``, ``object``,
``via``), so each event becomes one readable system note; they hold ids and the
playbook's own titles, never input values or ticket text.
"""

from uuid import uuid5

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.playbooks import PlaybookRunRef
from vibesoar_db import models as db
from vibesoar_worker.playbooks.builtin import EVENT_NAMESPACE

VIA = "orchestration"


async def emit(
    sessions: async_sessionmaker[AsyncSession],
    ref: PlaybookRunRef,
    event: str,
    key: str,
    *,
    actor_id: str | None,
    verb: str,
    obj: str,
    extra: dict[str, JsonValue] | None = None,
) -> bool:
    """Write ``playbook.<event>`` once per (run, key). Returns False if it existed."""
    payload: dict[str, JsonValue] = {
        "ticketId": ref.ticket_id,
        "playbookId": ref.playbook_id,
        "playbookVersion": ref.playbook_version,
        "playbookRunId": ref.id,
        "verb": verb,
        "object": obj,
        "via": VIA,
    }
    payload.update(extra or {})
    async with sessions() as session, session.begin():
        inserted = await session.scalar(
            insert(db.OutboxEvent)
            .values(
                event_id=uuid5(EVENT_NAMESPACE, f"playbook-run:{ref.id}:{key}"),
                event_type=f"playbook.{event}",
                aggregate_type="playbook_run",
                aggregate_id=ref.id,
                actor_id=actor_id,
                payload=payload,
            )
            .on_conflict_do_nothing(index_elements=["event_id"])
            .returning(db.OutboxEvent.id)
        )
    return inserted is not None
