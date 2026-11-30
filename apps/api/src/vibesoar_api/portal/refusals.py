"""Refused portal requests are counted and audited (NFR-06, NFR-15).

The answers that could be used to probe the directory, the inventory or someone's
entitlements (``not_requestable_for``, ``not_in_catalog``, ``already_requested``,
``not_in_inventory``) leave an audit record (``portal.request_refused``: operation, field
and reason, never the submitted values) and increase
``knots_portal_refusals_total{operation, reason}``. The audit record is committed before
the ``422`` leaves, so the refusal stays recorded although the request fails.
"""

from datetime import UTC, datetime

from prometheus_client import Counter
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.audit import Outcome
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal
from vibesoar_audit.writer import AUDIT_META_KEY
from vibesoar_db.models import OutboxEvent

EVENT = "portal.request_refused"
REFUSALS = Counter(
    "knots_portal_refusals_total",
    "Portal requests refused on a catalog, person or inventory check",
    ["operation", "reason"],
)


async def refuse(
    session: AsyncSession, principal: Principal, operation: str, error: ApiError
) -> ApiError:
    """Record ``error`` (a ``422`` with ``field`` and ``reason``) and return it to raise.

    Audit only: a refusal has no work item, so its event is marked processed for the
    activity writer at once and yields no activity entry."""
    reason = str(error.details.get("reason", "unknown"))
    fields = error.details.get("fields", [error.details.get("field", "")])
    REFUSALS.labels(operation=operation, reason=reason).inc()
    session.add(
        OutboxEvent(
            event_type=EVENT,
            aggregate_type="portal",
            aggregate_id=principal.user_id,
            actor_id=principal.user_id,
            payload={
                "operation": operation,
                "reason": reason,
                "fields": fields,
                AUDIT_META_KEY: {"outcome": Outcome.DENIED.value},
            },
            activity_processed_at=datetime.now(UTC),
        )
    )
    await session.commit()
    return error
