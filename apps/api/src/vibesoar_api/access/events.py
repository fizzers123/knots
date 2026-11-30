"""Domain events of JIT access. One outbox event per step, so every step becomes one
activity note on the ticket and one audit record (see README for the payload keys).

Payloads hold ids, slugs, timestamps and reason codes only: never ticket text, never a
connector message and never anything about a credential.
"""

from datetime import datetime
from typing import Final

from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.kernel.events import emit
from vibesoar_db.models import AccessSession as SessionRow

AGGREGATE: Final = "access_session"
VIA: Final = "jit-access"

REQUESTED: Final = "access_session.requested"
APPROVED: Final = "access_session.approved"
REJECTED: Final = "access_session.rejected"
ROLE_ACTIVATED: Final = "access_session.role_activated"
ACCOUNT_CHECKED_OUT: Final = "access_session.account_checked_out"
STARTED: Final = "access_session.started"
EXTENDED: Final = "access_session.extended"
ENDED: Final = "access_session.ended"
FAILED: Final = "access_session.failed"
REVOCATION_PENDING: Final = "access_session.revocation_pending"
"""Alert: the PAM did not confirm a revocation; the loop keeps retrying."""
REVIEWED: Final = "access_session.reviewed"

PROVIDER_LABELS: Final[dict[str, str]] = {
    "entra-pim": "JIT access, Entra PIM",
    "cyberark": "JIT access, CyberArk PAM",
    "defender-endpoint": "JIT access, Defender live response",
}


def iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def emit_session_event(
    session: AsyncSession,
    event_type: str,
    row: SessionRow,
    actor_id: str | None,
    *,
    verb: str,
    obj: str | None = None,
    provider: str | None = None,
    **fields: JsonValue,
) -> None:
    payload: dict[str, JsonValue] = {
        "ticketId": row.ticket_id,
        "sessionId": str(row.id),
        "entityRef": row.target_entity_id,
        "role": row.role,
        "method": row.method.value,
        "pamProvider": row.pam_provider,
        "status": row.status.value,
        "via": VIA,
        "viaLabel": PROVIDER_LABELS.get(provider or row.pam_provider, "JIT access"),
        "verb": verb,
        "object": obj or f"privileged access to {row.target_entity_id} as {row.role}",
        **fields,
    }
    emit(
        session,
        event_type=event_type,
        aggregate_type=AGGREGATE,
        aggregate_id=str(row.id),
        actor_id=actor_id,
        payload=payload,
    )
