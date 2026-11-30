"""The breach events (ADR 0028 PD8): exactly one per mutating call, on the breach ticket,
so each becomes one audit record and one activity entry (outbox).

Payloads carry ids, enums, counts, times and SHA-256 hashes only: never a title, a
rationale, a draft's or a notice's text, a note, a mailing reference, a name or CID. The
activity sentence (``verb`` and ``object``) is built from fixed words and configuration
labels (the controller's name, a regime's name).
"""

import hashlib
from typing import Final

from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.tickets.events import emit_ticket_event

CREATED: Final = "breach.created"
DISCOVERED_CORRECTED: Final = "breach.discovered_corrected"
"""AN-060: the approval that applied a correction of awareness (the last step)."""
DISCOVERY_CORRECTION_REQUESTED: Final = "breach.discovered_correction_requested"
DISCOVERY_CORRECTION_REJECTED: Final = "breach.discovered_correction_rejected"
DISCOVERY_CORRECTION_STEP_APPROVED: Final = "breach.discovered_correction_step_approved"
ASSESSED: Final = "breach.assessed"
SIGN_OFF_REQUESTED: Final = "breach.sign_off_requested"
SIGNED_OFF: Final = "breach.signed_off"
SIGN_OFF_REJECTED: Final = "breach.sign_off_rejected"
SIGN_OFF_STEP_APPROVED: Final = "breach.sign_off_step_approved"
DRAFT_CREATED: Final = "breach.draft_created"
DRAFT_APPROVED: Final = "breach.draft_approved"
DRAFT_REJECTED: Final = "breach.draft_rejected"
DRAFT_STEP_APPROVED: Final = "breach.draft_step_approved"
NOTICE_CREATED: Final = "breach.notice_created"
NOTICE_APPROVED: Final = "breach.notice_approved"
NOTICE_REJECTED: Final = "breach.notice_rejected"
NOTICE_STEP_APPROVED: Final = "breach.notice_step_approved"
NOTICE_RECORDED: Final = "breach.notice_recorded"
DELAY_REASON_GIVEN: Final = "breach.delay_reason_given"
"""AN-081: the reasons for the delay of a submission made late after it was sent."""
CLOSED: Final = "breach.closed"
"""AN-059: the closing ``transitionTicket`` of a breach, in place of ``ticket.transitioned``
(``vibesoar_api.tickets.mutations.TransitionEvent``): one activity entry, one audit record."""

EVENT_TYPES: Final = frozenset(
    {
        CREATED,
        DISCOVERED_CORRECTED,
        DISCOVERY_CORRECTION_REQUESTED,
        DISCOVERY_CORRECTION_REJECTED,
        DISCOVERY_CORRECTION_STEP_APPROVED,
        ASSESSED,
        SIGN_OFF_REQUESTED,
        SIGNED_OFF,
        SIGN_OFF_REJECTED,
        SIGN_OFF_STEP_APPROVED,
        DRAFT_CREATED,
        DRAFT_APPROVED,
        DRAFT_REJECTED,
        DRAFT_STEP_APPROVED,
        NOTICE_CREATED,
        NOTICE_APPROVED,
        NOTICE_REJECTED,
        NOTICE_STEP_APPROVED,
        NOTICE_RECORDED,
        DELAY_REASON_GIVEN,
        CLOSED,
    }
)


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def emit(
    session: AsyncSession,
    event_type: str,
    ticket_id: str,
    actor_id: str,
    payload: dict[str, JsonValue],
) -> None:
    emit_ticket_event(session, event_type, ticket_id, actor_id, payload)
