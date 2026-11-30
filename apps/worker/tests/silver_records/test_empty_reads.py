"""NB-042: an inventory read that delivered nothing is a batch only for a source whose
datasets include ``silver.inventory_reads`` (``fortigate``), and its record notebook then
records it with zero items in the read's own transaction; every other source submits
nothing for an empty read, as before. ``read`` reaches only a notebook that declares it.
Real sandbox, scratch database; synthetic data only."""

from datetime import UTC, datetime
from typing import Final

from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_worker.capability_data.catalog import SilverSchedule
from vibesoar_worker.kernels.tick import TickOutcome, TickStatus
from vibesoar_worker.silver_records.batch import SilverBatch
from vibesoar_worker.silver_records.catalog import RecordNotebook, StaticRecords
from vibesoar_worker.silver_records.runner import run_records
from vibesoar_worker.silver_records.runtime import COMMITTED, SilverRuntime, counts_empty_reads
from vibesoar_worker.silver_records.settings import SilverSettings

from .conftest import (
    ROOT,
    SOURCE,
    Sessions,
    add_version,
    cmdb_notebook,
    fast_sandbox,
    needs_sandbox,
    silver_rows,
)

pytestmark = needs_sandbox

FORTIGATE: Final = ROOT / "capabilities" / "firewall_policy" / "silver/silver-fortigate.ipynb"
FLOW: Final = "t-fortigate-empty-reads"
READ_AT: Final = datetime(2026, 10, 28, 9, 15, tzinfo=UTC)
FAST: Final = SilverSettings(enabled=True, attempts=1, retry_seconds=0.01)
EMPTY: Final = TickOutcome(kernel_id="intake:x", status=TickStatus.DONE, port={"entries": []})


async def _no_sleep(_seconds: float) -> None:
    return None


async def fortigate(owner: Sessions) -> RecordNotebook:
    data = FORTIGATE.read_bytes()
    await add_version(owner, data, version=1, status=FlowVersionStatus.IN_PROD, flow_id=FLOW)
    return RecordNotebook.load("firewall_policy/silver-fortigate", FLOW, 1, data)


def test_only_a_source_that_counts_its_reads_takes_an_empty_inventory_read() -> None:
    assert counts_empty_reads("fortigate", "inventory")
    assert not counts_empty_reads("fortigate", "events")
    for other in (SOURCE, "fortinac", "active-directory", "tenable", "defender-xdr"):
        assert not counts_empty_reads(other, "inventory"), other


async def test_an_empty_read_of_another_source_submits_nothing(sessions: Sessions) -> None:
    silver = SilverRuntime(
        sessions, StaticRecords({SOURCE: cmdb_notebook()}), settings=FAST, sleep=_no_sleep
    )
    schedule = SilverSchedule("ticketing/silver-servicenow-cmdb", 1, SOURCE, 900)
    await silver.scheduled(schedule, EMPTY)
    silver.after_tick(SOURCE, "inventory", READ_AT)
    assert silver._queues == {}
    await silver.drain()
    assert await silver_rows(sessions, "cmdb_services") == []


async def test_an_empty_read_of_fortigate_is_recorded_with_no_items(
    sessions: Sessions, owner: Sessions
) -> None:
    """An empty ``events`` read records nothing; the empty ``inventory`` read is recorded."""
    notebook = await fortigate(owner)
    silver = SilverRuntime(
        sessions,
        StaticRecords({"fortigate": notebook}),
        settings=FAST,
        sleep=_no_sleep,
        now=lambda: READ_AT,
    )
    schedule = SilverSchedule("firewall_policy/silver-fortigate", 1, "fortigate", 900)
    await silver.scheduled(schedule, EMPTY)
    silver.after_tick("fortigate", "events", READ_AT)
    await silver.drain()
    assert silver.status["fortigate"].last_outcome == COMMITTED
    rows = await silver_rows(sessions, "inventory_reads")
    assert [r for r, _, _ in rows] == [
        {"sourceId": "fortigate", "observedAt": "2026-10-28T09:15:00Z", "items": 0}
    ]
    assert await silver_rows(sessions, "inventory") == []


async def test_read_reaches_only_a_notebook_that_declares_it(owner: Sessions) -> None:
    notebook = await fortigate(owner)
    run = await run_records(
        notebook,
        SilverBatch("fortigate", "inventory", READ_AT),
        sandbox=fast_sandbox(),
        max_records=10,
    )
    assert run.succeeded
    assert [p.target.name for p in run.prepared] == ["inventory_reads"]
    cmdb = await run_records(
        cmdb_notebook(),
        SilverBatch(SOURCE, "inventory", READ_AT),
        sandbox=fast_sandbox(),
        max_records=10,
    )
    without_a_read_parameter = cmdb
    assert (without_a_read_parameter.succeeded, without_a_read_parameter.prepared) == (True, [])
