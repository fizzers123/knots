"""The canary step ``bronze_shipped`` (LY-031, ADR 0019 section 6.3 "Canaries").

While an external layer backend is active, the canary's Bronze items must be shipped
within the ship interval plus 2 minutes (``vibesoar.layers.ship`` runs every minute). The
step reads ``bronze_events.shipped_at`` of the canary's items, which the ship task sets
only after the backend took the file: no call to the backend, so the canary never waits
for or depends on the lakehouse.

- **skipped** without an active external backend (``builtin`` only), for a source above
  the backend's cap (never shipped, LG8), and when the items are not in Bronze (the step
  ``bronze_recorded`` fails that);
- **waits** while an item is unshipped and its deadline has not passed;
- **passes** when every item was shipped in time (the message names the lag in seconds);
- **fails** when an item was shipped late or not by its deadline, or when the active
  backend is not loaded in this worker (fail closed). A failure marks the **backend**
  degraded (``knots_layers_backend_degraded{backend}`` = 1, a warning), never a flow: the
  hot path is unaffected, nothing is rolled back. A passing step clears it.

Messages hold counts and seconds only.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final
from uuid import UUID

import structlog
from prometheus_client import Gauge
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.content_tests import CanaryStepStatus
from vibesoar_db import models as db
from vibesoar_layers.ceilings import ceiling
from vibesoar_policy.classification import rank
from vibesoar_worker.layers.loader import LoadState

log = structlog.get_logger("vibesoar.canary")

SHIP_SLACK: Final = timedelta(minutes=2)
DEFAULT_SHIP_INTERVAL: Final = timedelta(seconds=60)

DEGRADED = Gauge(
    "knots_layers_backend_degraded",
    "1 while the active external layer backend failed the canary step bronze_shipped",
    ["backend"],
)


@dataclass(frozen=True, slots=True)
class ShippedCheck:
    """The step's verdict; ``status=None`` while an item may still be shipped in time."""

    status: CanaryStepStatus | None
    message: str | None = None
    degraded: str | None = None
    """The backend this failure marks degraded."""


async def _shipping(
    session: AsyncSession, ids: Sequence[UUID]
) -> list[tuple[datetime, datetime | None]]:
    """``(received_at, shipped_at)`` of the first row of each id (a re-read is a second)."""
    rows = await session.execute(
        select(db.BronzeEvent.id, db.BronzeEvent.received_at, db.BronzeEvent.shipped_at)
        .where(db.BronzeEvent.id.in_(list(ids)))
        .order_by(db.BronzeEvent.received_at)
    )
    first: dict[UUID, tuple[datetime, datetime | None]] = {}
    for row_id, received, shipped in rows:
        first.setdefault(row_id, (received, shipped))
    return list(first.values())


def _degrade(backend: str, check: ShippedCheck) -> ShippedCheck:
    DEGRADED.labels(backend=backend).set(1)
    log.warning("layers backend degraded", backend=backend, step="bronze_shipped")
    return ShippedCheck(check.status, check.message, backend)


async def bronze_shipped(
    session: AsyncSession,
    ids: Sequence[UUID],
    source_id: str | None,
    state: LoadState,
    *,
    now: datetime,
    ship_interval: timedelta = DEFAULT_SHIP_INTERVAL,
) -> ShippedCheck:
    """See the module docstring. ``state``: this worker's loader (``vibesoar_worker
    .layers.loader().refresh()``)."""
    activation = state.activation
    if activation is None:
        return ShippedCheck(CanaryStepStatus.SKIPPED, "no external backend")
    backend = activation.backend_id
    cap = state.cap
    if state.backend is None or cap is None:
        failed = ShippedCheck(CanaryStepStatus.FAILED, "backend active but not loaded")
        return _degrade(backend, failed)
    if source_id is None or not ids:
        return ShippedCheck(CanaryStepStatus.SKIPPED, "no event")
    if rank(ceiling(source_id)) > rank(cap):
        return ShippedCheck(CanaryStepStatus.SKIPPED, "source above the backend's cap")
    found = await _shipping(session, ids)
    if len(found) < len(ids):
        return ShippedCheck(CanaryStepStatus.SKIPPED, "not in Bronze")
    allowed = ship_interval + SHIP_SLACK
    late = sum(
        1 for received, shipped in found if shipped is not None and shipped - received > allowed
    )
    waiting = [received for received, shipped in found if shipped is None]
    seconds = int(allowed.total_seconds())
    if late:
        return _degrade(
            backend,
            ShippedCheck(CanaryStepStatus.FAILED, f"{late} item(s) shipped after {seconds} s"),
        )
    if waiting:
        if now <= max(waiting) + allowed:
            return ShippedCheck(None, f"{len(waiting)} item(s) not shipped yet")
        return _degrade(
            backend,
            ShippedCheck(
                CanaryStepStatus.FAILED, f"{len(waiting)} item(s) not shipped within {seconds} s"
            ),
        )
    lag = max(int((shipped - received).total_seconds()) for received, shipped in found if shipped)
    DEGRADED.labels(backend=backend).set(0)
    return ShippedCheck(CanaryStepStatus.PASSED, f"{len(found)} item(s) shipped, lag {lag} s")
