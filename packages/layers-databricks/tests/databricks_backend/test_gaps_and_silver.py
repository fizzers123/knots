"""Gaps at the local purge, and the Silver history (``export_silver``)."""

import gzip
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from sqlalchemy import func, select

from vibesoar_contracts.enums import Classification, EntityKind
from vibesoar_contracts.layers import AUDIT_GAP_RECORDED
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.models import BronzeCounter, Entity, OutboxEvent, Signal
from vibesoar_db.rls import apply_system_scope
from vibesoar_layers import retention
from vibesoar_layers.settings import BronzeSettings
from vibesoar_layers_databricks.adapter import DatabricksAdapter
from vibesoar_layers_databricks.silver import ENTITY_COLUMNS, SIGNAL_COLUMNS
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld
from vibesoar_worker.layers.loader import LoadState
from vibesoar_worker.layers.shipping import ship_once

from .conftest import RETENTION_DAYS, Sessions
from .rows import PERSON, items, record

TABLES: Final = Path(__file__).resolve().parents[4] / "infra/lakehouse/databricks/tables.json"


def _columns(schema: str, name: str) -> tuple[str, ...]:
    tables = json.loads(TABLES.read_text(encoding="utf-8"))["tables"]
    [table] = [t for t in tables if (t["schema"], t["name"]) == (schema, name)]
    return tuple(c["name"] for c in table["columns"])


async def _purge(adapter: DatabricksAdapter, sessions: Sessions, before: datetime) -> int:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        gaps = await adapter.record_gaps(session, retention_days=RETENTION_DAYS, before=before)
        await retention.purge(
            session, before=before, settings=BronzeSettings(retention_days=RETENTION_DAYS)
        )
    return gaps


async def test_the_local_purge_counts_unshipped_rows_as_gaps(
    adapter: DatabricksAdapter, sessions: Sessions
) -> None:
    now = datetime.now(UTC)
    horizon = now - timedelta(days=RETENTION_DAYS)
    old = horizon - timedelta(days=1, hours=6)
    shipped = items("sentinel", old, 2)
    await record(sessions, shipped)
    await ship_once(sessions, LoadState(adapter=adapter, backend=adapter.backend(sessions)))
    never_shipped = items("sentinel", old + timedelta(minutes=1), 3)
    await record(sessions, never_shipped)
    cid_never_shipped_and_not_a_gap = items("dlp-gateway", old, 4)
    await record(sessions, cid_never_shipped_and_not_a_gap)
    recent_and_kept = items("fortianalyzer", now - timedelta(hours=1), 5)
    await record(sessions, recent_and_kept)
    gaps = await _purge(adapter, sessions, horizon)
    assert gaps == 3
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        counted = dict(
            (
                await session.execute(
                    select(BronzeCounter.source_id, func.sum(BronzeCounter.gaps)).group_by(
                        BronzeCounter.source_id
                    )
                )
            ).all()
        )
        events = list(
            await session.scalars(
                select(OutboxEvent).where(OutboxEvent.event_type == AUDIT_GAP_RECORDED)
            )
        )
    assert counted.get("sentinel") == 3
    assert not counted.get("dlp-gateway")
    assert not counted.get("fortianalyzer")
    [event] = events
    assert event.payload == {
        "backendId": "databricks",
        "sourceId": "sentinel",
        "day": old.date().isoformat(),
        "gaps": 3,
    }


def _signal(rows: list[object], classification: Classification) -> Signal:
    signal = Signal(
        id=uuid.uuid4(),
        source_id="sentinel",
        external_id=f"ly031-{uuid.uuid4().hex}",
        kind=SignalKind.ALERT,
        severity=SignalSeverity.LOW,
        title="Sign-in from a new country",
        observed_at=datetime.now(UTC) - timedelta(minutes=5),
        received_at=datetime.now(UTC) - timedelta(minutes=4),
        entity_refs=[f"user:{PERSON}"],
        disposition=SignalDisposition.NEW,
        classification=classification,
    )
    rows.append(signal)
    return signal


async def test_export_silver_ships_the_columns_of_the_reference_only(
    adapter: DatabricksAdapter, sessions: Sessions, lakehouse: LakehouseWorld
) -> None:
    """The ``cid`` signal is above the cap and stays home."""
    rows: list[object] = []
    kept = _signal(rows, Classification.CONFIDENTIAL)
    _signal(rows, Classification.CID)
    entity = Entity(
        id="user:ly031.person",
        kind=EntityKind.USER,
        display_name="LY031 Person",
        attributes={
            "department": "Finance",
            "uebaHr": {"restricted": True, "needToKnow": "hr", "classification": "cid"},
            "other": {"restricted": True, "needToKnow": "legal", "classification": "cid"},
        },
        sources=["entra-id"],
    )
    rows.append(entity)
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        session.add_all(rows)
    since = datetime.now(UTC) - timedelta(hours=1)
    report = await adapter.backend(sessions).export_silver(since)
    assert report.files == 2
    by_table: dict[str, list[dict[str, object]]] = {}
    for landed in lakehouse.files():
        assert landed.path[0] == "_silver"
        lines = [json.loads(line) for line in gzip.decompress(landed.data).splitlines()]
        by_table.setdefault(landed.path[1], []).extend(lines)
    signals = by_table["signals"]
    assert [s["id"] for s in signals] == [str(kept.id)]
    assert _columns("silver", "signals") == SIGNAL_COLUMNS
    assert set(signals[0]) == set(SIGNAL_COLUMNS)
    assert "ticket_id" not in signals[0]
    entities = [e for e in by_table["entities_daily"] if e["entity_id"] == entity.id]
    assert _columns("silver", "entities_daily") == ENTITY_COLUMNS
    assert set(entities[0]) == set(ENTITY_COLUMNS)
    assert json.loads(str(entities[0]["attributes"])) == {"department": "Finance"}
    assert "LY031 Person" not in json.dumps(by_table)


def test_the_bronze_columns_are_the_reference_tables() -> None:
    from vibesoar_layers.export import EXPORT_FIELDS
    from vibesoar_layers_databricks.statements import BRONZE_COLUMNS

    assert BRONZE_COLUMNS == EXPORT_FIELDS == _columns("bronze", "events")
