"""The equivalence shadow (ND11, NB-034): a consumer registered by its Gold issue is
computed both ways on PROD data, compared output by output, and the finished run is one
row of ``gold_equivalence_runs``; a passing run is the evidence a switch to ``gold``
needs (the database's trigger accepts it, for another person). The worker task binds the
args the API queues."""

import inspect
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
import structlog
from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError

from vibesoar_contracts.capability_data import AlertRecord
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import FlowVersionStatus
from vibesoar_contracts.notebooks import CapabilitySwitchMode, EquivalenceRunStatus
from vibesoar_db import models as db
from vibesoar_worker.capability_data import equivalence
from vibesoar_worker.capability_data.catalog import GoldNotebook
from vibesoar_worker.capability_data.equivalence import (
    CANDIDATE_FAILED,
    NO_CONSUMER,
    VERSION_MISMATCH,
    Consumer,
    EquivalenceContext,
    EquivalenceJob,
    Outputs,
    compare,
    run_equivalence,
)
from vibesoar_worker.capability_data.port import GoldPort
from vibesoar_worker.capability_data.settings import GoldSettings
from vibesoar_worker.capability_data.store import commit
from vibesoar_worker.capability_data.tasks import (
    EQUIVALENCE_TASK,
    QUEUE,
    gold_equivalence_task,
)

from .conftest import (
    MARKER,
    PROJECT,
    Sessions,
    add_gold_version,
    gold_meta,
    needs_sandbox,
    notebook_bytes,
    signal,
    write_silver,
)

JUSTIFICATION = "Evidence for switching Detection to Gold (CHG-2026-114)"
V1 = notebook_bytes(gold_meta(), PROJECT)
V2 = notebook_bytes(gold_meta(), PROJECT + "\n# candidate\n")


def job(version: int = 1) -> EquivalenceJob:
    return EquivalenceJob.model_validate(
        {
            "runId": str(uuid.uuid4()),
            "capability": "detection",
            "goldVersion": version,
            "requestedBy": "admin1",
            "startedAt": (datetime.now(UTC) - timedelta(seconds=5)).isoformat(),
            "justification": JUSTIFICATION,
        }
    )


async def legacy_alerts(context: EquivalenceContext) -> Outputs:
    """Today's output on PROD data, as a J4 consumer would compute it: the alerts of the
    Silver signals (here read straight from the Silver store)."""
    port = GoldPort(
        capability=context.capability,
        notebook_id="detection/gold",
        version=1,
        meta=GoldNotebook.load("detection/gold", 1, V1).meta,
        sessions=context.sessions,
        max_input_records=1000,
    )
    signals = await port.read("silver.signals", None)
    return {
        f"sentinel:{s['externalId']}": {"title": s["title"], "severity": s["severity"]}
        for s in signals
    }


async def gold_alerts(context: EquivalenceContext) -> Outputs:
    found = await context.gold.records("alerts")
    alerts = [a for a in found if isinstance(a, AlertRecord)]
    return {
        f"{a.provider}:{a.external_id}": {"title": a.title, "severity": a.severity.value}
        for a in alerts
    }


@pytest.fixture
def consumer() -> Iterator[Consumer]:
    registered = equivalence.register(
        Consumer("detection-correlation", Capability.DETECTION, legacy_alerts, gold_alerts)
    )
    yield registered
    equivalence.unregister(registered.name)


@pytest.fixture
async def prod_gold(owner: Sessions, sessions: Sessions) -> None:
    """Version 1 in PROD with its Gold committed from three Silver signals."""
    await add_gold_version(owner, V1, version=1, status=FlowVersionStatus.IN_PROD)
    await write_silver(sessions, [signal(1), signal(2), signal(3, severity="low")])
    port = GoldPort(
        capability=Capability.DETECTION,
        notebook_id="detection/gold",
        version=1,
        meta=GoldNotebook.load("detection/gold", 1, V1).meta,
        sessions=sessions,
        max_input_records=1000,
    )
    for record in await port.read("silver.signals", None):
        await port.emit_record(
            "gold.detection.alerts",
            {
                "provider": "sentinel",
                "externalId": record["externalId"],
                "via": "sentinel",
                "title": record["title"],
                "severity": record["severity"],
                "occurredAt": record["observedAt"],
            },
            None,
        )
    await commit(sessions, port)


async def no_loader(_id: str, _version: int, _commit: str, _digest: str) -> GoldNotebook | None:
    return None


async def run_row(owner: Sessions, run_id: str) -> db.GoldEquivalenceRunRow:
    async with owner() as session:
        row = await session.get(db.GoldEquivalenceRunRow, uuid.UUID(run_id))
    assert row is not None
    return row


def test_compare_counts_outputs_and_names_fields_never_values() -> None:
    legacy: Outputs = {"a": {"title": MARKER, "n": 1}, "b": {"n": 2}, "c": {"n": 3}}
    gold: Outputs = {"a": {"title": "other", "n": 1}, "b": {"n": 2}, "d": {"n": 4}}
    result = compare("x-consumer", legacy, gold)
    assert (result.compared, result.differing) == (4, 3)
    assert result.fields == ("(extra)", "(missing)", "title")
    assert MARKER not in str(result)


async def _switch_with_evidence(owner: Sessions, run_id: str, *, switched_by: str) -> None:
    async with owner() as session, session.begin():
        session.add(
            db.CapabilitySwitchRow(
                capability=Capability.DETECTION,
                mode=CapabilitySwitchMode.GOLD,
                gold_version=1,
                equivalence_run_id=uuid.UUID(run_id),
                justification=JUSTIFICATION,
                switched_by=switched_by,
            )
        )


async def test_a_run_of_the_prod_version_passes_and_is_the_switchs_evidence(
    consumer: Consumer, prod_gold: None, sessions: Sessions, owner: Sessions
) -> None:
    """The database accepts the run as the evidence of a switch by another platform admin,
    and refuses it to the person who requested the run."""
    del consumer, prod_gold
    found = job()
    result = await run_equivalence(found, sessions, no_loader)
    assert result.status is EquivalenceRunStatus.PASSED
    row = await run_row(owner, found.run_id)
    assert row.status is EquivalenceRunStatus.PASSED
    assert row.consumers == ["detection-correlation"]
    assert (row.compared, row.differing, row.differing_consumers) == (3, 0, [])
    assert row.requested_by == "admin1"
    await _switch_with_evidence(owner, found.run_id, switched_by="admin2")
    with pytest.raises(DBAPIError):
        await _switch_with_evidence(owner, found.run_id, switched_by="admin1")


async def test_a_difference_fails_the_run_with_counts_and_field_names_only(
    consumer: Consumer, prod_gold: None, sessions: Sessions, owner: Sessions
) -> None:
    del consumer, prod_gold
    await write_silver(
        sessions, [{**signal(2, title=MARKER), "observedAt": signal(9)["observedAt"]}]
    )
    found = job()
    with structlog.testing.capture_logs() as logs:
        result = await run_equivalence(found, sessions, no_loader)
    assert result.status is EquivalenceRunStatus.FAILED
    row = await run_row(owner, found.run_id)
    assert (row.compared, row.differing) == (3, 1)
    assert row.differing_consumers == ["detection-correlation"]
    named = next(e for e in logs if e["event"] == "gold.equivalence_consumer")
    assert named["fields"] == ["title"]
    assert MARKER not in str(logs)


async def test_a_consumer_that_raises_fails_the_run(
    prod_gold: None, sessions: Sessions, owner: Sessions
) -> None:
    del prod_gold

    async def broken(_context: EquivalenceContext) -> Outputs:
        raise RuntimeError(MARKER)

    equivalence.register(Consumer("detection-broken", Capability.DETECTION, broken, broken))
    try:
        found = job()
        with structlog.testing.capture_logs() as logs:
            result = await run_equivalence(found, sessions, no_loader)
    finally:
        equivalence.unregister("detection-broken")
    assert result.status is EquivalenceRunStatus.FAILED
    row = await run_row(owner, found.run_id)
    assert row.differing_consumers == ["detection-broken"]
    assert row.compared == 0
    assert MARKER not in str(logs)


async def test_without_a_registered_consumer_a_run_never_passes(
    prod_gold: None, sessions: Sessions, owner: Sessions
) -> None:
    del prod_gold
    found = job()
    result = await run_equivalence(found, sessions, no_loader)
    assert (result.status, result.code) == (EquivalenceRunStatus.FAILED, NO_CONSUMER)
    row = await run_row(owner, found.run_id)
    assert (row.consumers, row.compared) == ([], 0)


async def test_a_version_neither_in_prod_nor_in_test_fails(
    consumer: Consumer, prod_gold: None, sessions: Sessions
) -> None:
    del consumer, prod_gold
    result = await run_equivalence(job(version=7), sessions, no_loader)
    assert (result.status, result.code) == (EquivalenceRunStatus.FAILED, VERSION_MISMATCH)


async def test_a_job_delivered_twice_writes_its_row_once(
    consumer: Consumer, prod_gold: None, sessions: Sessions, owner: Sessions
) -> None:
    del consumer, prod_gold
    found = job()
    await run_equivalence(found, sessions, no_loader)
    await run_equivalence(found, sessions, no_loader)
    async with owner() as session:
        count = await session.scalar(
            select(func.count())
            .select_from(db.GoldEquivalenceRunRow)
            .where(db.GoldEquivalenceRunRow.id == uuid.UUID(found.run_id))
        )
    assert count == 1


@needs_sandbox
async def test_the_candidate_in_test_is_compared_from_one_tick_and_never_stored(
    consumer: Consumer, prod_gold: None, sessions: Sessions, owner: Sessions
) -> None:
    """The candidate's records stay in memory: the stored Gold records do not change."""
    del consumer, prod_gold
    await add_gold_version(owner, V2, version=2, status=FlowVersionStatus.IN_TEST)
    async with owner() as session:
        before = await session.scalar(select(func.count()).select_from(db.GoldRecord))
    loads: list[int] = []

    async def load(notebook_id: str, version: int, _commit: str, _digest: str) -> GoldNotebook:
        loads.append(version)
        return GoldNotebook.load(notebook_id, version, V2)

    not_in_prod_gold_yet = signal(4)
    await write_silver(sessions, [not_in_prod_gold_yet])
    found = job(version=2)
    result = await run_equivalence(found, sessions, load)
    assert loads == [2]
    assert result.status is EquivalenceRunStatus.PASSED, result
    assert result.compared == 4
    async with owner() as session:
        after = await session.scalar(select(func.count()).select_from(db.GoldRecord))
    assert after == before

    async def failing(notebook_id: str, version: int, _commit: str, _digest: str) -> GoldNotebook:
        return GoldNotebook.load(notebook_id, version, notebook_bytes(gold_meta(), "1/0\n"))

    failed = await run_equivalence(job(version=2), sessions, failing)
    assert (failed.status, failed.code) == (EquivalenceRunStatus.FAILED, CANDIDATE_FAILED)


@needs_sandbox
async def test_a_candidate_reading_changes_bootstraps_in_chunks_and_is_compared(
    consumer: Consumer, prod_gold: None, sessions: Sessions, owner: Sessions
) -> None:
    del consumer, prod_gold
    await add_gold_version(owner, V2, version=2, status=FlowVersionStatus.IN_TEST)
    changes = notebook_bytes(gold_meta(read="changes"), PROJECT)

    async def load(notebook_id: str, version: int, _commit: str, _digest: str) -> GoldNotebook:
        return GoldNotebook.load(notebook_id, version, changes)

    async with owner() as session:
        before = await session.scalar(select(func.count()).select_from(db.GoldRecord))
    result = await run_equivalence(
        job(version=2), sessions, load, settings=GoldSettings(chunk_records=1)
    )
    assert result.status is EquivalenceRunStatus.PASSED, result
    assert result.compared == 3, "every Silver signal, one chunk a tick"
    async with owner() as session:
        after = await session.scalar(select(func.count()).select_from(db.GoldRecord))
    assert after == before


def test_the_task_binds_the_args_the_api_queues() -> None:
    from vibesoar_api.notebooks import sync

    assert EQUIVALENCE_TASK == sync.EQUIVALENCE_TASK
    assert sync.QUEUE == QUEUE
    args_of_start_equivalence = {
        "runId": str(uuid.uuid4()),
        "capability": "detection",
        "goldVersion": 1,
        "requestedBy": "admin1",
        "startedAt": datetime.now(UTC).isoformat(),
        "justification": JUSTIFICATION,
    }
    inspect.signature(gold_equivalence_task).bind(**args_of_start_equivalence)
    from vibesoar_worker.app import app

    assert app.tasks[EQUIVALENCE_TASK].queue == QUEUE


async def test_a_job_with_invalid_args_writes_no_row(owner: Sessions) -> None:
    async with owner() as session:
        before = await session.scalar(select(func.count()).select_from(db.GoldEquivalenceRunRow))
    with structlog.testing.capture_logs() as logs:
        await gold_equivalence_task(
            runId="not-a-uuid",
            capability="orchestration",
            goldVersion=0,
            requestedBy="admin1",
            startedAt="yesterday",
            justification=MARKER,
        )
    async with owner() as session:
        after = await session.scalar(select(func.count()).select_from(db.GoldEquivalenceRunRow))
    assert after == before
    assert [e["event"] for e in logs] == ["gold.equivalence_job_rejected"]
    assert MARKER not in str(logs)
