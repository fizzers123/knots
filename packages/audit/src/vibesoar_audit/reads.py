"""Read access to sensitive data is audited too (NFR-06).

A read is not a domain action, so it must not show up in the activity feed. The helper
builds an outbox row that the audit writer consumes and whose ``activity_processed_at``
is already set, so the activity writer never sees it. The API wraps it in
``vibesoar_api.audit.record_read``.
"""

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import JsonValue

from vibesoar_audit.chain import Outcome, normalize_ip
from vibesoar_audit.writer import AUDIT_META_KEY
from vibesoar_contracts.enums import Classification
from vibesoar_db.models import OutboxEvent


class SensitiveResource(StrEnum):
    """Resources whose every read is audited. The value is the outbox aggregate type."""

    TICKET = "ticket"
    """Only tickets classified ``cid``; see :func:`is_sensitive_ticket`."""
    ACCESS_SESSION = "access_session"
    SECRET_REF = "secret_ref"  # noqa: S105 - a table name, not a secret
    AUDIT_LOG = "audit_log"
    ENTITY = "entity"
    """Only unmasked reads of a restricted attribute envelope, such as ``uebaHr``."""
    SIGNAL = "signal"
    """Signals classified ``cid``, and ``confidential`` ones of sensitive sources such as
    the DLP gateway (KN-013); the decision is the reading module's."""
    BREACH_REGISTER = "breach_register"
    """Every page and every export of the personal-data breach register (ADR 0028 PD4,
    AN-013), with the ids of the breaches it showed and, for an export, its hash."""


def is_sensitive_ticket(classification: Classification) -> bool:
    return classification is Classification.CID


def read_event(
    *,
    resource_type: SensitiveResource,
    resource_id: str,
    actor_id: str | None,
    verb: str = "read",
    outcome: Outcome = Outcome.SUCCESS,
    source_ip: str | None = None,
    details: dict[str, JsonValue] | None = None,
) -> OutboxEvent:
    """An outbox row for one read, for example ``ticket.read`` of ``SEC-INC-48213``.

    ``details`` must not contain the data that was read, secrets or CID values; it is for
    context such as the fields or the query used.
    """
    meta: dict[str, JsonValue] = {"outcome": outcome.value}
    ip = _safe_ip(source_ip)
    if ip is not None:
        meta["sourceIp"] = ip
    payload: dict[str, JsonValue] = {**(details or {}), AUDIT_META_KEY: meta}
    return OutboxEvent(
        event_type=f"{resource_type.value}.{verb}",
        aggregate_type=resource_type.value,
        aggregate_id=resource_id,
        actor_id=actor_id,
        payload=dict(payload),
        activity_processed_at=datetime.now(UTC),
    )


def _safe_ip(value: str | None) -> str | None:
    try:
        return normalize_ip(value)
    except ValueError:
        return None
