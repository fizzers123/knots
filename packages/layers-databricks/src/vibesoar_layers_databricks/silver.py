"""The Silver history: what ``export_silver`` ships (ADR 0019 section 6.2, LG8).

The columns are exactly those of ``infra/lakehouse/databricks/tables.json`` (LY-033), a
test compares them:

- ``silver.signals``: the KNOTS columns of signals **at or below the cap**, without
  ``ticket_id`` (Gold stays home, LG1) and without ``integrity_reason``; with the
  disposition;
- ``silver.entities_daily``: a daily snapshot of entity ids, kinds, sources and the
  attributes that are **not restricted** (never ``uebaHr`` or any need-to-know envelope,
  ``vibesoar_policy.need_to_know``), as one canonical JSON string. No display name.

Rows are read in system scope (the worker's), oldest first.
"""

import json
from collections.abc import Sequence
from datetime import UTC, date, datetime
from typing import Final

from pydantic import JsonValue
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.enums import Classification
from vibesoar_db.models import Entity, Signal
from vibesoar_layers.export import allowed
from vibesoar_policy.need_to_know import is_restricted_attribute

SIGNALS_TABLE: Final = "signals"
ENTITIES_TABLE: Final = "entities_daily"
SIGNAL_COLUMNS: Final = (
    "id",
    "source_id",
    "external_id",
    "kind",
    "severity",
    "title",
    "observed_at",
    "received_at",
    "received_date",
    "entity_refs",
    "disposition",
    "classification",
    "testing",
)
ENTITY_COLUMNS: Final = ("snapshot_date", "entity_id", "kind", "attributes", "sources")
MAX_SIGNALS: Final = 50_000
"""Per call; the next call continues from the last ``received_at``."""


def _utc(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat()


def signal_record(signal: Signal) -> dict[str, JsonValue]:
    received = signal.received_at.astimezone(UTC)
    return {
        "id": str(signal.id),
        "source_id": signal.source_id,
        "external_id": signal.external_id,
        "kind": signal.kind.value,
        "severity": signal.severity.value,
        "title": signal.title,
        "observed_at": _utc(signal.observed_at),
        "received_at": received.isoformat(),
        "received_date": received.date().isoformat(),
        "entity_refs": [str(e) for e in signal.entity_refs],
        "disposition": signal.disposition.value,
        "classification": signal.classification.value,
        "testing": signal.testing,
    }


def open_attributes(attributes: dict[str, JsonValue]) -> str:
    """The attributes without any restricted one, as canonical JSON."""
    kept = {k: v for k, v in attributes.items() if not is_restricted_attribute(k, v)}
    return json.dumps(kept, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _json_object(value: object) -> dict[str, JsonValue]:
    """The stored attributes as JSON (a JSONB object; anything else is no attribute)."""
    if not isinstance(value, dict):
        return {}
    loaded: dict[str, JsonValue] = json.loads(json.dumps(value, default=str))
    return loaded


def entity_record(entity: Entity, day: date) -> dict[str, JsonValue]:
    return {
        "snapshot_date": day.isoformat(),
        "entity_id": entity.id,
        "kind": entity.kind.value,
        "attributes": open_attributes(_json_object(entity.attributes)),
        "sources": [str(s) for s in sorted(entity.sources)],
    }


async def signals_since(
    session: AsyncSession, since: datetime, cap: Classification
) -> list[dict[str, JsonValue]]:
    levels = [c for c in Classification if allowed(c, cap)]
    found = await session.scalars(
        select(Signal)
        .where(Signal.received_at >= since, Signal.classification.in_(levels))
        .order_by(Signal.received_at, Signal.id)
        .limit(MAX_SIGNALS)
    )
    return [signal_record(s) for s in found]


async def entity_snapshot(session: AsyncSession, day: date) -> list[dict[str, JsonValue]]:
    found = await session.scalars(select(Entity).order_by(Entity.id))
    return [entity_record(e, day) for e in found]


def by_day(records: Sequence[dict[str, JsonValue]]) -> dict[str, list[dict[str, JsonValue]]]:
    days: dict[str, list[dict[str, JsonValue]]] = {}
    for record in records:
        days.setdefault(str(record["received_date"]), []).append(record)
    return days
