"""Canary items never become Silver records of PROD (NB-037, security review LR-1).

A canary of a Silver record notebook or a Gold notebook publishes registered events into a
PROD source; the read that fetches them (detection's poll, a scheduled read) hands them to
the Silver runtime with the source's real items. Before a batch runs, every event item that
looks like a canary (an entity of the reserved format, ``canary_lookalike``) is looked up:

- registered by a canary run within ``hours`` (24) and naming only that run's declared
  entities (``vibesoar_policy.testing.classify_signal``, the same rule as the signal
  intake): **left out** of the batch. The canary runs PROD's version on it itself and keeps
  the records in ``canary_records`` only (``vibesoar_worker.canary.records``);
- not registered: a **real** item. It stays in the batch and is flagged
  ``canary_impersonation`` (``knots_silver_canary_items_total{outcome="impersonation"}``,
  a log line with the source and the item's seal id), as the intake flags a look-alike
  signal.

A batch without a look-alike costs no database read. Logs carry the source, counts and seal
ids only, never a value.
"""

from dataclasses import replace
from datetime import datetime, timedelta
from typing import Final

import structlog
from pydantic import JsonValue

from vibesoar_policy.testing import SignalTrust, canary_lookalike, classify_signal
from vibesoar_worker.silver_records import metrics
from vibesoar_worker.silver_records.batch import SilverBatch
from vibesoar_worker.silver_records.catalog import Sessions

log = structlog.get_logger(__name__)

REGISTRATION_HOURS: Final = 24
"""As the intake's ``VIBESOAR_SIGNALS_CANARY_REGISTRATION_HOURS`` default."""
LEFT_OUT: Final = "left_out"
IMPERSONATION: Final = "impersonation"


def _looks_like_canary(item: dict[str, JsonValue]) -> tuple[str, list[str]] | None:
    """``(event id, entity ids)`` of an event item that names a canary-format entity."""
    record = item.get("record")
    if not isinstance(record, dict):
        return None
    event_id, entities = record.get("id"), record.get("entityIds")
    if not isinstance(event_id, str) or not isinstance(entities, list):
        return None
    refs = [e for e in entities if isinstance(e, str)]
    if not refs or not any(canary_lookalike(r) for r in refs):
        return None
    return event_id, refs


async def without_canaries(
    sessions: Sessions, batch: SilverBatch, now: datetime, *, hours: int = REGISTRATION_HOURS
) -> SilverBatch:
    """``batch`` without the items a canary run registered (LR-1). Raises the database's
    error when the registrations cannot be read: the batch is tried again, never run with
    a canary item in it."""
    from vibesoar_worker.detection.store import signal_id
    from vibesoar_worker.signals.store import canary_registrations

    candidates: dict[str, tuple[int, list[str]]] = {}
    for index, item in enumerate(batch.items):
        found = _looks_like_canary(item)
        if found is not None:
            candidates[str(signal_id(batch.source, found[0]))] = (index, found[1])
    if not candidates:
        return batch
    async with sessions() as session, session.begin():
        registrations = await canary_registrations(
            session, sorted(candidates), now - timedelta(hours=hours)
        )
    left: set[int] = set()
    for sid, (index, refs) in candidates.items():
        trust = classify_signal(sid, refs, registrations.get(sid))
        if trust is SignalTrust.TESTING:
            left.add(index)
        elif trust is SignalTrust.CANARY_IMPERSONATION:
            metrics.CANARY_ITEMS.labels(batch.source, IMPERSONATION).inc()
            log.warning(
                "silver.canary_impersonation",
                source=batch.source,
                item=str(batch.items[index].get("id")),
            )
    if not left:
        return batch
    metrics.CANARY_ITEMS.labels(batch.source, LEFT_OUT).inc(len(left))
    kept = [i for i in range(len(batch.items)) if i not in left]
    return replace(
        batch,
        items=tuple(batch.items[i] for i in kept),
        keys=tuple(batch.keys[i] for i in kept),
    )


__all__ = ["IMPERSONATION", "LEFT_OUT", "REGISTRATION_HOURS", "without_canaries"]
