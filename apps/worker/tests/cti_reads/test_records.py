"""AN-050: a CTI read's ``cti.ingested`` (ADR 0030 CT9).

- one outbox event per read (aggregate ``cti_collection``: an audit record, no ticket, so no
  activity entry) and its collection's row in ``cti_reads``, in one transaction; a second
  write of the same read writes nothing (never a partial and a full record);
- a row is replaced only by a later read; a failed read keeps its code and its counts so
  far and is a ``failure`` in the audit trail;
- the poll itself counts a read that failed in Bronze, delivered nothing, or has no Silver
  runtime; a read that delivered items to a Silver runtime is left to Silver;
- counts and codes only: no object content, no server text.

Synthetic counts only; the ``taxii-cti`` instance is demo version 2's ``cti-mock``.
"""

from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import uuid4

import pytest
from prometheus_client import REGISTRY
from pydantic import JsonValue
from sqlalchemy import select

from vibesoar_connector_sdk.stix.counts import IngestCounts
from vibesoar_contracts.flows import FlowRunStatus
from vibesoar_db import models as db
from vibesoar_worker.capability_data.catalog import SilverSchedule
from vibesoar_worker.cti_reads import reads, record
from vibesoar_worker.kernels.tick import TickOutcome, TickStatus
from vibesoar_worker.silver_records import runtime as silver
from vibesoar_worker.silver_records.batch import SealedKey, SilverBatch
from vibesoar_worker.silver_records.catalog import StaticRecords
from vibesoar_worker.silver_records.runner import RecordRun

from .conftest import COLLECTION, INSTANCE, Sessions

pytestmark = pytest.mark.usefixtures("configured")

T0: Final = datetime(2026, 11, 21, 7, 0, tzinfo=UTC)
SCHEDULE: Final = SilverSchedule("detection/silver-taxii-cti", 1, "taxii-cti", 300)


def counts(**changes: object) -> IngestCounts:
    values: dict[str, object] = {
        "instance_id": INSTANCE,
        "collection_id": COLLECTION,
        "read": 14,
        "accepted": 9,
        "context": 2,
        "refused": {"tlp_red_refused": 1, "not_read": 2},
    }
    values.update(changes)
    return IngestCounts.model_validate(values)


async def events(owner: Sessions) -> list[db.OutboxEvent]:
    async with owner() as session, session.begin():
        found = await session.scalars(
            select(db.OutboxEvent)
            .where(db.OutboxEvent.event_type == record.EVENT)
            .order_by(db.OutboxEvent.id)
        )
        return list(found)


async def rows(owner: Sessions) -> list[db.CtiRead]:
    async with owner() as session, session.begin():
        return list(await session.scalars(select(db.CtiRead)))


def _metric(name: str, **labels: str) -> float:
    found = REGISTRY.get_sample_value(name, labels)
    return 0.0 if found is None else found


async def test_a_read_writes_one_audit_event_and_its_collections_row(
    system: Sessions, owner: Sessions
) -> None:
    async with system() as session, session.begin():
        assert await record.write(session, counts(), read_key="k1", finished_at=T0)
    [event] = await events(owner)
    assert (event.aggregate_type, event.aggregate_id, event.actor_id) == (
        "cti_collection",
        f"{INSTANCE}:{COLLECTION}",
        None,
    )
    assert event.event_id == record.read_id("k1")
    assert event.payload["read"] == 14
    assert event.payload["refused"] == {"not_read": 2, "tlp_red_refused": 1}
    assert event.payload["failed"] is None
    assert "audit" not in event.payload
    [row] = await rows(owner)
    assert (row.instance_id, row.collection_id, row.read_id) == (
        INSTANCE,
        COLLECTION,
        record.read_id("k1"),
    )
    assert (row.read, row.accepted, row.context, row.failed) == (14, 9, 2, None)
    assert row.refused == {"not_read": 2, "tlp_red_refused": 1}


async def test_a_read_is_written_once_never_a_partial_and_a_full_record(
    system: Sessions, owner: Sessions
) -> None:
    partial = counts(accepted=3, context=0, refused={}, failed="silver_failed")
    async with system() as session, session.begin():
        assert await record.write(session, partial, read_key="k2", finished_at=T0)
    async with system() as session, session.begin():
        later = T0 + timedelta(minutes=1)
        assert not await record.write(session, counts(), read_key="k2", finished_at=later)
    [event] = await events(owner)
    assert event.payload["failed"] == "silver_failed"
    [row] = await rows(owner)
    assert (row.accepted, row.failed) == (3, "silver_failed")


async def test_a_failed_read_is_a_failure_in_the_audit_trail(
    system: Sessions, owner: Sessions
) -> None:
    async with system() as session, session.begin():
        await record.write(
            session, counts(failed="envelope_invalid"), read_key="k3", finished_at=T0
        )
    [event] = await events(owner)
    assert event.payload["audit"] == {"outcome": "failure"}


async def test_a_row_is_replaced_only_by_a_later_read(system: Sessions, owner: Sessions) -> None:
    """Both reads are in the audit trail, whichever row stays."""
    async with system() as session, session.begin():
        await record.write(session, counts(read=14), read_key="new", finished_at=T0)
    async with system() as session, session.begin():
        earlier = counts(read=3, accepted=3, context=0, refused={})
        await record.write(session, earlier, read_key="old", finished_at=T0 - timedelta(hours=1))
    [row] = await rows(owner)
    assert row.read_id == record.read_id("new")
    assert len(await events(owner)) == 2
    async with system() as session, session.begin():
        later = counts(read=0, accepted=0, context=0, refused={})
        await record.write(session, later, read_key="newer", finished_at=T0 + timedelta(hours=1))
    [row] = await rows(owner)
    assert (row.read_id, row.read) == (record.read_id("newer"), 0)


def _outcome(status: TickStatus, entries: list[JsonValue]) -> TickOutcome:
    return TickOutcome("intake:taxii-cti", status, port={"entries": entries})


def _entry(item: str, *, delivered: bool, reject: str | None = None) -> list[JsonValue]:
    return ["feed", T0.isoformat(), item, "stored", reject, None, delivered, "indicator"]


ITEM_A: Final = "0b7c9a52-6a41-4c55-9d1e-3b1f0d0e0a01"
ITEM_B: Final = "0b7c9a52-6a41-4c55-9d1e-3b1f0d0e0a02"


async def test_a_read_that_failed_in_bronze_writes_zero_and_its_code(
    system: Sessions, owner: Sessions
) -> None:
    before = _metric("knots_cti_reads_total", instance=INSTANCE, outcome="failed")
    await reads.after_events_read(
        system, SCHEDULE, T0, _outcome(TickStatus.FAILED, []), "envelope_invalid"
    )
    [row] = await rows(owner)
    assert (row.read, row.accepted, row.context, row.refused, row.failed) == (
        0,
        0,
        0,
        {},
        "envelope_invalid",
    )
    assert _metric("knots_cti_reads_total", instance=INSTANCE, outcome="failed") == before + 1


async def test_a_read_code_that_is_not_a_code_is_read_failed(
    system: Sessions, owner: Sessions
) -> None:
    await reads.after_events_read(
        system, SCHEDULE, T0, _outcome(TickStatus.FAILED, []), "The server said: no"
    )
    [row] = await rows(owner)
    assert row.failed == reads.READ_FAILED


async def test_a_read_that_delivered_nothing_counts_the_seals_refusals(
    system: Sessions, owner: Sessions
) -> None:
    entries: list[JsonValue] = [_entry(ITEM_A, delivered=False, reject="oversize")]
    await reads.after_events_read(system, SCHEDULE, T0, _outcome(TickStatus.DONE, entries), None)
    [row] = await rows(owner)
    assert (row.read, row.refused, row.failed) == (1, {"oversize": 1}, None)


async def test_a_read_that_delivered_items_is_left_to_silver(
    system: Sessions, owner: Sessions
) -> None:
    entries: list[JsonValue] = [_entry(ITEM_A, delivered=True), _entry(ITEM_B, delivered=True)]
    silver.install(silver.SilverRuntime(system, StaticRecords({})))
    try:
        await reads.after_events_read(
            system, SCHEDULE, T0, _outcome(TickStatus.DONE, entries), None
        )
    finally:
        silver.install(None)
    assert await rows(owner) == []
    assert await events(owner) == []


async def test_a_read_without_a_silver_runtime_is_counted_as_not_processed(
    system: Sessions, owner: Sessions
) -> None:
    entries: list[JsonValue] = [
        _entry(ITEM_A, delivered=True),
        _entry(ITEM_B, delivered=False, reject="too_deep"),
    ]
    await reads.after_events_read(system, SCHEDULE, T0, _outcome(TickStatus.DONE, entries), None)
    [row] = await rows(owner)
    assert (row.read, row.accepted, row.refused, row.failed) == (
        2,
        0,
        {"too_deep": 1},
        reads.SILVER_NOT_RUNNING,
    )


async def test_another_source_writes_nothing(system: Sessions, owner: Sessions) -> None:
    other = SilverSchedule("ticketing/silver-servicenow-cmdb", 1, "servicenow-cmdb", 300)
    await reads.after_events_read(system, other, T0, _outcome(TickStatus.FAILED, []), "x_failed")
    assert await rows(owner) == []


async def test_without_an_instance_in_force_nothing_is_written(
    system: Sessions, owner: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    from vibesoar_worker.cti_indicators import silver_parameters

    monkeypatch.setattr(silver_parameters, "in_force", lambda: None)
    before = _metric("knots_cti_reads_unrecorded_total", code="instance_not_configured")
    await reads.after_events_read(system, SCHEDULE, T0, _outcome(TickStatus.FAILED, []), "x")
    assert await rows(owner) == []
    after = _metric("knots_cti_reads_unrecorded_total", code="instance_not_configured")
    assert after == before + 1


def _batch(
    items: int, *, unrecoverable: int = 0, sealed_refused: tuple[tuple[str, int], ...] = ()
) -> SilverBatch:
    keys = tuple(SealedKey(T0, uuid4()) for _ in range(items))
    wired: tuple[dict[str, JsonValue], ...] = tuple(
        {"id": str(k.item_id), "sha256": "0" * 64} for k in keys
    )
    return SilverBatch(
        "taxii-cti", "events", T0, wired, keys, unrecoverable, sealed_refused=sealed_refused
    )


NAMED: Final[dict[str, JsonValue]] = {"instance_id": INSTANCE, "collection_id": COLLECTION}


def test_a_run_that_ran_through_accounts_for_every_object() -> None:
    run = RecordRun(FlowRunStatus.SUCCEEDED, parameters=dict(NAMED))
    run.ignored = 1
    run.reasons["not_read"] += 1
    batch = _batch(4, unrecoverable=1, sealed_refused=(("oversize", 1),))
    found = reads.ingest_of_run(batch, run, failed=None)
    assert found is not None
    assert (found.read, found.accepted, found.context) == (6, 0, 1)
    assert found.refused == {"not_read": 1, "oversize": 1, "unaccounted": 2, "unrecoverable": 1}
    assert found.failed is None


def test_a_run_that_failed_keeps_what_it_counted() -> None:
    run = RecordRun(FlowRunStatus.FAILED, parameters=dict(NAMED))
    run.ignored = 1
    run.reasons["Not A Code!"] += 1
    found = reads.ingest_of_run(_batch(5), run, failed="silver_failed")
    assert found is not None
    assert (found.read, found.accepted, found.context, found.failed) == (5, 0, 1, "silver_failed")
    assert found.refused == {"other": 1}
    assert found.counted == 2
