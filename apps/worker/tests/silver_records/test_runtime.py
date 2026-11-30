"""NB-036: the Silver runtime on sealed items (real sandbox, real seals, a scratch DB).

- a batch's records, its notification and its rejections are one transaction: a failed
  commit leaves none of them, and nothing is told to the Gold runtime;
- a record the store refuses is counted and never stored;
- a batch run twice writes nothing twice;
- a failing notebook writes nothing, degrades only its source, and goes to the durable
  queue after its attempts;
- the durable queue and the scheduled ticks read a batch back from its seals; a seal
  without its payload is counted;
- a testing tick and a full queue are not taken;
- the rows carry the dataset's classification: a person below it sees none.
"""

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Final

import pytest
from prometheus_client import REGISTRY
from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.pool import QueuePool

from vibesoar_connector_sdk import InventoryItem
from vibesoar_connector_sdk.broker import run_marks
from vibesoar_contracts.layers import MAX_ITEM_BYTES
from vibesoar_layers.calls import listen_connect
from vibesoar_worker.capability_data.catalog import SilverSchedule
from vibesoar_worker.capability_data.notify import SilverChange, SilverListener
from vibesoar_worker.flows import store as flow_store
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.kernels.tick import TickOutcome, TickStatus
from vibesoar_worker.silver_records import runtime as runtime_module
from vibesoar_worker.silver_records import tasks
from vibesoar_worker.silver_records.batch import SilverBatch
from vibesoar_worker.silver_records.catalog import RecordNotebook, StaticRecords
from vibesoar_worker.silver_records.readback import load_batch
from vibesoar_worker.silver_records.runner import RecordRun, run_records
from vibesoar_worker.silver_records.runtime import (
    COMMITTED,
    FAILED,
    NO_NOTEBOOK,
    QUEUED,
    WRITE_FAILED,
    SilverRuntime,
)
from vibesoar_worker.silver_records.settings import SilverSettings

from .conftest import (
    SOURCE,
    Sessions,
    cmdb_notebook,
    needs_sandbox,
    outcome_rows,
    runs_of,
    seal_inventory,
    service,
    silver_rows,
    variant,
)

pytestmark = needs_sandbox

FAST: Final = SilverSettings(enabled=True, attempts=2, retry_seconds=0.01, queue_batches=2)


async def _no_sleep(_seconds: float) -> None:
    return None


def runtime(
    sessions: Sessions, notebooks: StaticRecords | None = None, **changes: object
) -> SilverRuntime:
    settings = FAST.model_copy(update=changes) if changes else FAST
    catalog = notebooks if notebooks is not None else StaticRecords({SOURCE: cmdb_notebook()})
    return SilverRuntime(sessions, catalog, settings=settings, sleep=_no_sleep)


class Heard:
    def __init__(self) -> None:
        self.changes: list[SilverChange] = []

    def __call__(self, change: SilverChange | None) -> None:
        if change is not None:
            self.changes.append(change)


@pytest.fixture
async def heard(engine: AsyncEngine) -> AsyncIterator[Heard]:
    found = Heard()
    listener = SilverListener(listen_connect(engine), found)
    await listener.start()
    assert await listener.wait_connected(5)
    yield found
    await listener.stop()


async def _settle() -> None:
    await asyncio.sleep(0.5)


def _metric(name: str, **labels: str) -> float:
    found = REGISTRY.get_sample_value(name, labels)
    return 0.0 if found is None else found


async def test_a_batch_its_notification_and_its_rejections_are_committed_together(
    sessions: Sessions, heard: Heard
) -> None:
    good, broken = service("AA-3601"), service("AA-3602", busines_criticality="9 - unheard of")
    batch = await seal_inventory(sessions, [good, broken])
    assert await runtime(sessions).handle(batch) == COMMITTED
    [(record, version, classification)] = await silver_rows(sessions, "cmdb_services")
    assert (record["serviceId"], record["criticality"], version) == ("AA-3601", "tier1", 1)
    assert classification == "confidential"
    assert len(await silver_rows(sessions, "inventory")) == 2
    ids = [str(i["id"]) for i in batch.items]
    assert await outcome_rows(sessions, ids) == [(ids[1], "schema")]
    assert ("PROD", "succeeded", 2, 3, 1) in await runs_of(
        sessions, "ticketing-silver-servicenow-cmdb"
    )
    await _settle()
    assert {c.payload() for c in heard.changes} >= {
        "cmdb_services@servicenow-cmdb",
        "inventory@servicenow-cmdb",
    }


async def test_a_failed_commit_writes_and_tells_nothing_and_goes_to_the_queue(
    sessions: Sessions, heard: Heard, monkeypatch: pytest.MonkeyPatch
) -> None:
    batch = await seal_inventory(
        sessions, [service("AA-3611"), service("AA-3612", busines_criticality="9")]
    )

    async def broken(*_args: object, **_kwargs: object) -> None:
        raise SQLAlchemyError("the database is gone")

    monkeypatch.setattr(flow_store, "insert_run", broken)
    deferred: list[SilverBatch] = []

    async def defer(found: SilverBatch) -> None:
        deferred.append(found)

    silver = runtime(sessions)
    silver.defer = defer
    assert await silver.handle(batch) == QUEUED
    assert deferred == [batch]
    assert await silver_rows(sessions, "cmdb_services") == []
    assert await outcome_rows(sessions, [str(i["id"]) for i in batch.items]) == []
    await _settle()
    assert heard.changes == []
    assert silver.readiness_warnings() == ["silver_failing:servicenow-cmdb"]
    assert silver.status[SOURCE].last_outcome == WRITE_FAILED


async def test_a_refused_record_is_counted_and_never_stored(
    sessions: Sessions, owner: Sessions
) -> None:
    code = (
        "import knots\n"
        "for item in knots.read('bronze.servicenow-cmdb'):\n"
        "    knots.emit('silver.cmdb_services', {'sourceId': 'servicenow-cmdb',\n"
        "        'serviceId': 'AA-3621', 'entityId': 'service:aa-9999', 'name': 'x',\n"
        "        'criticality': 'tier1', 'dataClassification': 'internal',\n"
        "        'ownerId': 'rhuber', 'ownerName': 'R', 'businessUnit': 'F'}, item=item)\n"
    )
    notebook = await variant(owner, "refused", code)
    batch = await seal_inventory(sessions, [service("AA-3621")])
    before = _metric(
        "knots_silver_records_refused_total",
        source=SOURCE,
        dataset="cmdb_services",
        code="record_invalid",
    )
    assert await runtime(sessions, StaticRecords({SOURCE: notebook})).handle(batch) == COMMITTED
    assert await silver_rows(sessions, "cmdb_services") == []
    after = _metric(
        "knots_silver_records_refused_total",
        source=SOURCE,
        dataset="cmdb_services",
        code="record_invalid",
    )
    assert after == before + 1
    ids = [str(i["id"]) for i in batch.items]
    assert await outcome_rows(sessions, ids) == [(ids[0], "contract")], "a counted skip"


async def test_a_batch_run_twice_writes_nothing_twice(sessions: Sessions) -> None:
    batch = await seal_inventory(
        sessions, [service("AA-3631"), service("AA-3632", owned_by={"user_name": "Not Valid"})]
    )
    silver = runtime(sessions)
    assert await silver.handle(batch) == COMMITTED
    assert await silver.handle(batch) == COMMITTED
    assert [v for _, v, _ in await silver_rows(sessions, "cmdb_services")] == [1]
    assert len(await outcome_rows(sessions, [str(i["id"]) for i in batch.items])) == 1


async def test_a_failing_notebook_writes_nothing_and_degrades_only_its_source(
    sessions: Sessions, owner: Sessions
) -> None:
    failing = await variant(owner, "failing", "raise ValueError('a failing Silver notebook')\n")
    batch = await seal_inventory(sessions, [service("AA-3641")])
    deferred: list[SilverBatch] = []

    async def defer(found: SilverBatch) -> None:
        deferred.append(found)

    silver = runtime(sessions, StaticRecords({SOURCE: failing}))
    silver.defer = defer
    assert await silver.handle(batch) == QUEUED
    assert deferred == [batch]
    assert await silver.handle(batch, durable=True) == FAILED
    assert await silver_rows(sessions, "cmdb_services") == []
    assert silver.readiness_warnings() == ["silver_failing:servicenow-cmdb"]
    other = await seal_inventory(sessions, [service("AA-3642")], source="tenable", request="assets")
    assert await silver.handle(other) == NO_NOTEBOOK
    assert silver.readiness_warnings() == ["silver_failing:servicenow-cmdb"]


async def test_a_refused_notebook_runs_nothing(sessions: Sessions) -> None:
    batch = await seal_inventory(sessions, [service("AA-3651")])
    silver = runtime(sessions, StaticRecords({SOURCE: "hash_mismatch"}), attempts=1)
    assert await silver.handle(batch) == "refused:hash_mismatch"
    assert await silver_rows(sessions, "cmdb_services") == []


async def test_the_durable_queue_reads_a_batch_back_and_counts_lost_seals(
    sessions: Sessions,
) -> None:
    kept = await seal_inventory(sessions, [service("AA-3661")])
    lost = await seal_inventory(sessions, [service("AA-3662")], enabled=False)
    keys = [*kept.keys, *lost.keys]
    found = await load_batch(sessions, SOURCE, "inventory", kept.observed_at, keys)
    assert (len(found.items), found.unrecoverable) == (1, 1)
    assert found.items[0]["record"] == kept.items[0]["record"]
    assert found.items[0]["data"] == kept.items[0]["data"]
    assert found.items[0]["sha256"] == kept.items[0]["sha256"]
    before = _metric("knots_silver_items_unrecoverable_total", source=SOURCE)
    silver = runtime(sessions)
    runtime_module.install(silver)
    try:
        await tasks.run_job(
            source=SOURCE,
            operation="inventory",
            observed_at=kept.observed_at.isoformat(),
            keys=[k.to_json() for k in keys],
        )
    finally:
        runtime_module.install(None)
    assert _metric("knots_silver_items_unrecoverable_total", source=SOURCE) == before + 1
    [(record, _, _)] = await silver_rows(sessions, "cmdb_services")
    assert record["serviceId"] == "AA-3661"


async def test_a_queued_batch_that_keeps_failing_is_tried_again(
    sessions: Sessions, owner: Sessions
) -> None:
    failing = await variant(owner, "still-failing", "raise ValueError('still failing')\n")
    batch = await seal_inventory(sessions, [service("AA-3671")])
    runtime_module.install(runtime(sessions, StaticRecords({SOURCE: failing}), attempts=1))
    try:
        with pytest.raises(tasks.BatchRetryError):
            await tasks.run_job(
                source=SOURCE,
                operation="inventory",
                observed_at=batch.observed_at.isoformat(),
                keys=[k.to_json() for k in batch.keys],
            )
    finally:
        runtime_module.install(None)
    assert tasks.lock_of(batch) == f"silver:{batch.key}"


async def test_a_scheduled_tick_becomes_a_batch(sessions: Sessions) -> None:
    sealed = await seal_inventory(sessions, [service("AA-3681")])
    summary: dict[str, JsonValue] = {
        "entries": [
            [
                "table_cmdb_ci",
                k.received_at.isoformat(),
                str(k.item_id),
                "stored",
                None,
                None,
                True,
                None,
            ]
            for k in sealed.keys
        ]
    }
    silver = runtime(sessions)
    schedule = SilverSchedule("ticketing/silver-servicenow-cmdb", 1, SOURCE, 3600)
    await silver.scheduled(
        schedule,
        TickOutcome(kernel_id="intake:servicenow-cmdb", status=TickStatus.DONE, port=summary),
    )
    await silver.drain()
    [(record, _, _)] = await silver_rows(sessions, "cmdb_services")
    assert record["serviceId"] == "AA-3681"
    await silver.scheduled(
        schedule,
        TickOutcome(kernel_id="intake:servicenow-cmdb", status=TickStatus.FAILED, port=summary),
    )
    await silver.drain()


async def test_a_testing_tick_a_closed_runtime_and_a_full_queue_take_nothing(
    sessions: Sessions,
) -> None:
    """The queue holds one batch."""
    batch = await seal_inventory(sessions, [service("AA-3691")])
    silver = runtime(sessions, queue_batches=1)
    with run_marks(testing=True):
        silver.after_tick(
            SOURCE, "inventory", batch.observed_at, items=batch.items, keys=batch.keys
        )
    silver.after_tick(
        "defender-xdr", "events", batch.observed_at, items=batch.items, keys=batch.keys
    )
    assert silver._queues == {}
    assert silver.submit(batch) is True
    assert silver.submit(batch) is False
    await silver.drain()
    await silver.aclose()
    assert silver.submit(batch) is False


async def test_the_hook_reads_back_a_tick_another_process_ran(sessions: Sessions) -> None:
    sealed = await seal_inventory(sessions, [service("AA-3695")])
    silver = runtime(sessions)
    silver.after_tick(SOURCE, "inventory", sealed.observed_at, unread=list(sealed.keys))
    await silver.drain()
    [(record, _, _)] = await silver_rows(sessions, "cmdb_services")
    assert record["serviceId"] == "AA-3695"


async def test_a_person_below_the_datasets_classification_sees_no_row(
    sessions: Sessions, owner: Sessions
) -> None:
    batch = await seal_inventory(sessions, [service("AA-3699")])
    assert await runtime(sessions).handle(batch) == COMMITTED

    async def visible(clearance: str) -> int:
        async with owner() as session, session.begin():
            await session.execute(text("SET LOCAL ROLE app_rw"))
            await session.execute(
                text("SELECT set_config('vibesoar.max_classification', :c, true)"),
                {"c": clearance},
            )
            found = await session.scalar(
                text("SELECT count(*) FROM silver_records WHERE dataset = 'cmdb_services'")
            )
            return int(found or 0)

    assert await visible("internal") == 0
    assert await visible("confidential") == 1


async def test_no_transaction_is_open_while_the_notebook_runs(
    sessions: Sessions, engine: AsyncEngine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """NB-035 orders Silver writes under a transaction-scoped lock: the run and the
    preparation happen before the write transaction opens, never inside one."""
    batch = await seal_inventory(sessions, [service("AA-3698")])
    seen: list[int] = []
    pool = engine.pool
    assert isinstance(pool, QueuePool)

    async def watched(
        notebook: RecordNotebook,
        found: SilverBatch,
        *,
        sandbox: SandboxSettings,
        max_records: int,
        configured: bool = False,
    ) -> RecordRun:
        seen.append(pool.checkedout())
        return await run_records(
            notebook, found, sandbox=sandbox, max_records=max_records, configured=configured
        )

    monkeypatch.setattr(runtime_module, "run_records", watched)
    assert await runtime(sessions).handle(batch) == COMMITTED
    assert seen == [0]


def _near_the_bronze_cap(number: str) -> InventoryItem:
    """A service whose sealed payload is just under the Bronze cap (64 KiB): its
    ``silver.inventory`` record, which wraps it, is over 64 KiB."""
    item = service(number, u_note="")
    size = len(json.dumps(item.model_dump(mode="json", by_alias=True), separators=(",", ":")))
    filler = MAX_ITEM_BYTES - 20 - size
    return service(number, u_note="x" * filler)


async def test_an_oversize_record_is_a_counted_skip_and_the_batch_is_written(
    sessions: Sessions,
) -> None:
    big, small = _near_the_bronze_cap("AA-3701"), service("AA-3702")
    batch = await seal_inventory(sessions, [big, small])
    assert len(json.dumps(batch.items[0]["data"], separators=(",", ":"))) < MAX_ITEM_BYTES
    before = _metric("knots_silver_items_rejected_total", source=SOURCE, reason="oversize")
    assert await runtime(sessions).handle(batch) == COMMITTED
    ids = [str(i["id"]) for i in batch.items]
    assert await outcome_rows(sessions, ids) == [(ids[0], "oversize")]
    after = _metric("knots_silver_items_rejected_total", source=SOURCE, reason="oversize")
    assert after == before + 1
    inventory = [r["entityId"] for r, _, _ in await silver_rows(sessions, "inventory")]
    assert inventory == ["service:aa-3702"], "the rest of the batch is written"
    services = sorted(
        str(r["serviceId"]) for r, _, _ in await silver_rows(sessions, "cmdb_services")
    )
    assert services == ["AA-3701", "AA-3702"]
