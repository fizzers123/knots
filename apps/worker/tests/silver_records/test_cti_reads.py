"""AN-050: a ``taxii-cti`` read's ``cti.ingested``, written by the Silver runtime (real
sandbox, real seals, a scratch database).

- a committed read writes exactly one record with its counts (accepted, context, refused
  per reason, the seal's refusals), in the commit's transaction; the same batch again
  writes nothing more;
- a read that fails part-way writes exactly one record with what its last attempt counted
  and a ``silver_*`` code, once no attempt is left; never a partial and a full one;
- a batch handed to the durable queue writes nothing until its job ends: the job's success
  writes the full record, its last failed attempt the partial one;
- a source without a PROD notebook writes a failed record; another source writes none.

Synthetic STIX objects only: the fictional national CERT, documentation addresses.
"""

import json
from datetime import datetime
from typing import Final

import pytest
from pydantic import JsonValue
from sqlalchemy import select, text

from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_connector_sdk.broker.seal import SealCandidate, SealContext
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.layers import BronzeStep
from vibesoar_db import models as db
from vibesoar_layers.sealing import BronzeSealWriter
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.cti_indicators import silver_parameters
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.silver_records import runtime as runtime_module
from vibesoar_worker.silver_records import tasks
from vibesoar_worker.silver_records.batch import SealedKey, SilverBatch, wire_item
from vibesoar_worker.silver_records.catalog import RecordNotebook, StaticRecords
from vibesoar_worker.silver_records.runtime import COMMITTED, FAILED, NO_NOTEBOOK, QUEUED

from .conftest import (
    ROOT,
    SOURCE,
    Sessions,
    add_version,
    cmdb_notebook,
    needs_sandbox,
    seal_inventory,
    service,
)
from .test_configured_parameters import READ_AT, SILVER, demo_v2
from .test_runtime import runtime

FLOW: Final = "detection-silver-taxii-cti"
INSTANCE: Final = "cti-mock"
COLLECTION: Final = "ebc76be2-9180-5b2d-810d-269de39a3b17"
PAYLOADS: Final = (
    ROOT / "capabilities" / "detection" / "scenarios" / "silver-taxii-cti" / "payloads"
)
FEED: Final = ROOT / "capabilities" / "detection" / "fixtures" / "taxii-cti" / "feed.json"
ATTACK_PATTERN: Final[dict[str, JsonValue]] = {
    "type": "attack-pattern",
    "spec_version": "2.1",
    "id": "attack-pattern--0c7b5b88-8ff7-4a4d-aa9d-feb398cd0061",
    "created": "2026-10-28T06:00:00.000Z",
    "modified": "2026-10-28T06:00:00.000Z",
    "name": "Spearphishing Attachment",
}
STOPPED: Final = "raise RuntimeError('stopped before the rows')"


@pytest.fixture
def in_force(monkeypatch: pytest.MonkeyPatch) -> None:
    compiled = demo_v2()
    monkeypatch.setattr(silver_parameters, "in_force", lambda: compiled)


def objects() -> list[dict[str, JsonValue]]:
    """The feed's identity (context) and C2 indicator (accepted), a TLP:RED indicator
    (refused) and an attack pattern (a type KNOTS does not read)."""
    feed: list[dict[str, JsonValue]] = json.loads(FEED.read_text(encoding="utf-8"))["objects"]
    red = json.loads((PAYLOADS / "red-indicator.json").read_text(encoding="utf-8"))
    return [*feed, red, ATTACK_PATTERN]


def taxii(data: bytes | None = None) -> RecordNotebook:
    return RecordNotebook.load("detection/silver-taxii-cti", FLOW, 1, data or SILVER.read_bytes())


def stopped_notebook() -> bytes:
    """``silver-taxii-cti`` failing part-way: context and refusals counted, then it stops
    before its rows."""
    document = json.loads(SILVER.read_text(encoding="utf-8"))
    marker = "for raw, item in rows:\n    emit(raw, item, context)"
    for cell in document["cells"]:
        source = "".join(cell["source"]) if isinstance(cell["source"], list) else cell["source"]
        if marker in source:
            cell["source"] = source.replace(marker, STOPPED)
            break
    else:
        msg = "the notebook's row loop moved"
        raise AssertionError(msg)
    return json.dumps(document, indent=1).encode()


async def seal_feed(
    sessions: Sessions,
    found: list[dict[str, JsonValue]],
    sealed_refused: tuple[tuple[str, int], ...] = (),
) -> SilverBatch:
    """``found`` sealed by the Bronze seal writer as the items of one events read."""
    writer = BronzeSealWriter(sessions, item_id=signal_id, settings=BronzeSettings(enabled=True))
    candidates = [
        SealCandidate(
            event_kind=str(o["type"]),
            occurred_at=datetime.fromisoformat(str(o["modified"])),
            size=len(json.dumps(o)),
            transport_id=str(o["id"]),
            payload=o,
        )
        for o in found
    ]
    receipts = await writer.seal(SealContext("taxii-cti", "feed", BronzeStep.INTAKE), candidates)
    wired = [
        wire_item(
            r.item_id,
            r.sha256,
            "feed",
            o,
            ConnectorEvent(
                id=str(o["id"]),
                kind=str(o["type"]),
                occurred_at=datetime.fromisoformat(str(o["modified"])),
                payload=o,
            ),
        )
        for r, o in zip(receipts, found, strict=True)
    ]
    keys = [SealedKey(r.received_at, r.item_id) for r in receipts]
    return SilverBatch(
        "taxii-cti",
        "events",
        READ_AT,
        tuple(wired),
        tuple(keys),
        sealed_refused=sealed_refused,
    )


@pytest.fixture
async def flow(owner: Sessions) -> None:
    """``silver-taxii-cti``'s flow in PROD (a committed run's ``flow_runs`` row names it)."""
    await add_version(
        owner, SILVER.read_bytes(), version=1, status=FlowVersionStatus.IN_PROD, flow_id=FLOW
    )


async def records(sessions: Sessions) -> list[dict[str, object]]:
    async with sessions() as session, session.begin():
        found = await session.scalars(
            select(db.OutboxEvent)
            .where(db.OutboxEvent.event_type == "cti.ingested")
            .order_by(db.OutboxEvent.id)
        )
        return [dict(e.payload) for e in found]


async def row(sessions: Sessions) -> db.CtiRead | None:
    async with sessions() as session, session.begin():
        return await session.get(db.CtiRead, (INSTANCE, COLLECTION))


@pytest.fixture
async def clean(owner: Sessions) -> None:
    async with owner() as session, session.begin():
        await session.execute(text("DELETE FROM outbox WHERE event_type = 'cti.ingested'"))
        await session.execute(text("DELETE FROM cti_reads"))


pytestmark = [needs_sandbox, pytest.mark.usefixtures("in_force", "clean", "flow")]


def _counts(payload: dict[str, object]) -> tuple[object, ...]:
    return (
        payload["read"],
        payload["accepted"],
        payload["context"],
        payload["refused"],
        payload["failed"],
    )


async def test_a_committed_read_writes_exactly_one_record_with_its_counts(
    sessions: Sessions,
) -> None:
    """The same read again writes nothing more."""
    batch = await seal_feed(sessions, objects(), sealed_refused=(("oversize", 2),))
    silver = runtime(sessions, StaticRecords({"taxii-cti": taxii()}))
    assert await silver.handle(batch) == COMMITTED
    [payload] = await records(sessions)
    assert (payload["instanceId"], payload["collectionId"]) == (INSTANCE, COLLECTION)
    assert _counts(payload) == (
        6,
        1,
        1,
        {"not_read": 1, "oversize": 2, "tlp_red_refused": 1},
        None,
    )
    found = await row(sessions)
    assert found is not None
    assert (found.read, found.accepted, found.context, found.failed) == (6, 1, 1, None)
    assert await silver.handle(batch) == COMMITTED
    assert len(await records(sessions)) == 1


async def test_a_read_that_fails_part_way_writes_one_record_with_its_counts_so_far(
    sessions: Sessions,
) -> None:
    """Without a durable queue the live path's attempt is the last one."""
    batch = await seal_feed(sessions, objects())
    silver = runtime(sessions, StaticRecords({"taxii-cti": taxii(stopped_notebook())}))
    assert await silver.handle(batch) == FAILED
    [payload] = await records(sessions)
    assert _counts(payload) == (4, 0, 1, {"not_read": 1}, "silver_failed")
    found = await row(sessions)
    assert found is not None
    assert (found.read, found.accepted, found.failed) == (4, 0, "silver_failed")


async def test_a_queued_read_is_counted_by_its_job_once(sessions: Sessions) -> None:
    """The job counts the read, not the live path, and only at its last attempt."""
    batch = await seal_feed(sessions, objects(), sealed_refused=(("too_deep", 1),))
    deferred: list[SilverBatch] = []

    async def defer(found: SilverBatch) -> None:
        deferred.append(found)

    failing = runtime(sessions, StaticRecords({"taxii-cti": taxii(stopped_notebook())}))
    failing.defer = defer
    assert await failing.handle(batch) == QUEUED
    assert await records(sessions) == []
    keys: list[list[JsonValue]] = [k.to_json() for k in batch.keys]
    refused: dict[str, JsonValue] = dict(deferred[0].sealed_refused)

    async def job(*, final: bool) -> None:
        await tasks.run_job(
            batch.source, batch.operation, batch.observed_at.isoformat(), keys, refused, final=final
        )

    runtime_module.install(failing)
    try:
        with pytest.raises(tasks.BatchRetryError):
            await job(final=False)
        assert await records(sessions) == []
    finally:
        runtime_module.install(None)
    runtime_module.install(runtime(sessions, StaticRecords({"taxii-cti": taxii()})))
    try:
        await job(final=True)
    finally:
        runtime_module.install(None)
    [payload] = await records(sessions)
    assert _counts(payload) == (
        5,
        1,
        1,
        {"not_read": 1, "tlp_red_refused": 1, "too_deep": 1},
        None,
    )


async def test_the_last_attempt_of_a_queued_read_writes_its_partial_record(
    sessions: Sessions,
) -> None:
    batch = await seal_feed(sessions, objects())
    runtime_module.install(
        runtime(sessions, StaticRecords({"taxii-cti": taxii(stopped_notebook())}))
    )
    try:
        with pytest.raises(tasks.BatchRetryError):
            await tasks.run_job(
                source=batch.source,
                operation=batch.operation,
                observed_at=batch.observed_at.isoformat(),
                keys=[k.to_json() for k in batch.keys],
                final=True,
            )
    finally:
        runtime_module.install(None)
    [payload] = await records(sessions)
    assert _counts(payload) == (4, 0, 1, {"not_read": 1}, "silver_failed")
    assert tasks.is_final_attempt(tasks.RETRY_STRATEGY.max_attempts or 0)
    assert not tasks.is_final_attempt(0)


async def test_a_read_without_a_prod_notebook_writes_a_failed_record(sessions: Sessions) -> None:
    batch = await seal_feed(sessions, objects()[:2])
    assert await runtime(sessions, StaticRecords({})).handle(batch) == NO_NOTEBOOK
    [payload] = await records(sessions)
    assert _counts(payload) == (2, 0, 0, {}, "silver_no_notebook")


async def test_another_sources_batch_writes_no_cti_record(sessions: Sessions) -> None:
    batch = await seal_inventory(sessions, [service("AA-5001")])
    silver = runtime(sessions, StaticRecords({SOURCE: cmdb_notebook()}))
    assert await silver.handle(batch) == COMMITTED
    assert await records(sessions) == []
