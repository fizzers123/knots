"""The events of a hold (ADR 0029 IR10), one per held ticket, and the audited read.

Every order, task, release request and release decision writes **one outbox event per held
ticket** (aggregate ``ticket``): one audit record and one activity entry on each of them.
They are written in system scope (``system_writes``): a ``legal_counsel`` holds tickets
they do not read, and the outbox check (migration 0040) refuses a person's event on a
ticket the person's scope does not see. The actor stays the person.

Payloads carry no free text: Legal's reference, the reasons, the object of a task, the
product's reference and every note travel as SHA-256 only. The activity sentence names
the hold's id (``LH-<n>``) and nothing else of it.

A read of holds (``listLegalHolds``) is one ``legal_hold.read`` audit record per hold
returned, committed before the answer leaves (as ``vibesoar_api.audit.record_read``).
"""

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Final

from fastapi import Request
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.audit.reads import client_ip
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.tickets.events import emit_ticket_event
from vibesoar_audit.chain import Outcome, normalize_ip
from vibesoar_audit.writer import AUDIT_META_KEY
from vibesoar_db.models import OutboxEvent
from vibesoar_db.rls import system_writes

ORDERED: Final = "legal_hold.ordered"
TASK_ADDED: Final = "legal_hold.task_added"
TASK_CONFIRMED: Final = "legal_hold.task_confirmed"
RELEASE_REQUESTED: Final = "legal_hold.release_requested"
RELEASE_STEP_APPROVED: Final = "legal_hold.release_step_approved"
RELEASE_REJECTED: Final = "legal_hold.release_rejected"
RELEASED: Final = "legal_hold.released"
READ: Final = "legal_hold.read"
AGGREGATE: Final = "legal_hold"

VERBS: Final = {
    ORDERED: "placed this work item under legal hold",
    TASK_ADDED: "added an external hold task to legal hold",
    TASK_CONFIRMED: "confirmed an external hold task of legal hold",
    RELEASE_REQUESTED: "asked to release legal hold",
    RELEASE_STEP_APPROVED: "approved a release step of legal hold",
    RELEASE_REJECTED: "kept legal hold",
    RELEASED: "released legal hold",
}


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


async def emit_on_held(
    session: AsyncSession,
    event_type: str,
    hold_id: str,
    held: Sequence[str],
    actor_id: str,
    payload: dict[str, JsonValue],
) -> None:
    """One event per held ticket, in system scope, flushed."""
    async with system_writes(session):
        for ticket_id in held:
            emit_ticket_event(
                session,
                event_type,
                ticket_id,
                actor_id,
                {
                    "verb": VERBS[event_type],
                    "object": hold_id,
                    "legalHoldId": hold_id,
                    "heldTickets": len(held),
                    **payload,
                },
            )


async def record_reads(
    session: AsyncSession,
    principal: Principal,
    hold_ids: Sequence[str],
    request: Request | None,
) -> None:
    """One ``legal_hold.read`` audit record per hold, committed (never an activity)."""
    meta: dict[str, JsonValue] = {"outcome": Outcome.SUCCESS.value}
    try:
        ip = normalize_ip(client_ip(request))
    except ValueError:
        ip = None
    if ip is not None:
        meta["sourceIp"] = ip
    now = datetime.now(UTC)
    for hold_id in hold_ids:
        session.add(
            OutboxEvent(
                event_type=READ,
                aggregate_type=AGGREGATE,
                aggregate_id=hold_id,
                actor_id=principal.user_id,
                payload={AUDIT_META_KEY: dict(meta)},
                activity_processed_at=now,
            )
        )
    if hold_ids:
        await session.commit()
