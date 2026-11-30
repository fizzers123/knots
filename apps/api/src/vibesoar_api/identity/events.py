"""Domain events of the identity module. Exactly one per mutation (outbox, ``kernel.events``).

Every payload names the ticket (``ticketId``), so the activity consumer writes the note
on it, and describes the sentence with ``verb`` and ``object`` plus ``via``/``viaLabel``
and ``entityRef``. Payloads hold ids, states and group names only, never reasons, notes
or other free text (those stay in provenance and the membership record).

The events from ``PROVISIONING_STARTED`` on are emitted by the reconciler (actor KNOTS).
"""

from typing import Final

from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.events import emit

AGGREGATE: Final = "identity"
VIA: Final = "identity"
VIA_LABEL: Final = "Identity"

ACCESS_REQUESTED: Final = "identity.access_requested"
JOINER_PLANNED: Final = "identity.joiner_planned"
MOVER_PLANNED: Final = "identity.mover_planned"
LEAVER_SCHEDULED: Final = "identity.leaver_scheduled"
REVIEW_STARTED: Final = "identity.review_started"
REVIEW_DECIDED: Final = "identity.review_decided"
RESPONSE_REQUESTED: Final = "identity.response_action_requested"
TEMPORARY_REMOVAL_REQUESTED: Final = "identity.temporary_removal_requested"
RUN_DECIDED: Final = "identity.action_run_decided"
PROVISIONING_STARTED: Final = "identity.provisioning_started"
REQUEST_CLOSED: Final = "identity.request_closed"
MEMBERSHIP_CHANGED: Final = "identity.membership_changed"
TEMPORARY_REMOVAL_REVERTED: Final = "identity.temporary_removal_reverted"
REMOVAL_STARTED: Final = "identity.removal_started"
LEAVER_STARTED: Final = "identity.leaver_started"
LEAVER_FINISHED: Final = "identity.leaver_finished"
ASSESSMENT_RECORDED: Final = "identity.assessment_recorded"
"""A KNOTS Simple Identity Governance decision noted on its work item (SM-012)."""


def emit_identity_event(
    session: AsyncSession,
    event_type: str,
    *,
    ticket_id: str,
    aggregate_id: str,
    actor_id: str | None,
    verb: str,
    object_: str,
    payload: dict[str, JsonValue],
    entity_ref: str | None = None,
    via: str = VIA,
    via_label: str = VIA_LABEL,
) -> None:
    body: dict[str, JsonValue] = {
        "ticketId": ticket_id,
        "verb": verb[:200],
        "object": object_[:500],
        "via": via,
        "viaLabel": via_label,
        **payload,
    }
    if entity_ref is not None:
        body["entityRef"] = entity_ref
    emit(
        session,
        event_type=event_type,
        aggregate_type=AGGREGATE,
        aggregate_id=aggregate_id[:256],
        actor_id=actor_id,
        payload=body,
    )
