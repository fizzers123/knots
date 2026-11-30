"""The CTI indicator sync right after Silver (AN-032, review point 2): the commit of a
``taxii-cti`` Silver run queues ``vibesoar.cti.indicators.now`` for each instance it wrote,
once (the queueing lock is the idempotency key), and that job alone takes a revocation into
the graph: the indicator stops matching without waiting for the 5-minute schedule."""

import json
from datetime import timedelta
from typing import Final

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.datasets import RecordLayer
from vibesoar_contracts.flows import FlowRunStatus
from vibesoar_contracts.notebooks import NotebookMeta
from vibesoar_contracts.silver import CtiIndicatorRecord
from vibesoar_layers.datasets import RecordWriter
from vibesoar_worker.cti_indicators import tasks, trigger
from vibesoar_worker.flows import store as flow_store
from vibesoar_worker.silver_records import store
from vibesoar_worker.silver_records.batch import SilverBatch
from vibesoar_worker.silver_records.catalog import RecordNotebook
from vibesoar_worker.silver_records.runner import RecordRun

from .configured import demo_v2, in_force
from .test_sync import NOW, T0, attributes, matches, row

STIX: Final = "indicator--a44111db-74ad-56fe-b0ad-91fd97dc39d7"
OTHER: Final = "indicator--b44111db-74ad-56fe-b0ad-91fd97dc39d7"
"""Each test its own indicator: Silver keeps what an earlier test wrote."""
ENTITY: Final = "ip:198.51.100.68"
OTHER_ENTITY: Final = "ip:198.51.100.69"
NOTEBOOK: Final = "detection/silver-taxii-cti"
JOBS: Final = text(
    "SELECT id, args, lock FROM procrastinate_jobs "
    "WHERE queueing_lock = :key AND status = 'todo' ORDER BY id"
)


def notebook() -> RecordNotebook:
    meta = NotebookMeta.model_validate(
        {
            "kind": "silver",
            "capability": "detection",
            "source": "taxii-cti",
            "inputs": [{"dataset": "bronze.taxii-cti"}],
            "outputs": ["silver.cti_indicators", "silver.cti_reports"],
        }
    )
    return RecordNotebook(NOTEBOOK, "detection--silver-taxii-cti", 1, b"{}", meta)


async def commit_silver(
    system: async_sessionmaker[AsyncSession],
    records: list[CtiIndicatorRecord],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A succeeded Silver run of ``taxii-cti`` committed by ``silver_records.store``."""

    async def no_flow_run(*_args: object, **_kwargs: object) -> None:
        """The flow_runs row needs the flow's registration, not under test."""
        return None

    monkeypatch.setattr(flow_store, "insert_run", no_flow_run)
    writer = RecordWriter(
        layer=RecordLayer.SILVER,
        notebook_id=NOTEBOOK,
        notebook_version=1,
        outputs=["silver.cti_indicators"],
        source="taxii-cti",
    )
    documents: list[dict[str, JsonValue]] = [
        json.loads(r.model_dump_json(by_alias=True)) for r in records
    ]
    prepared = [writer.prepare("silver.cti_indicators", d, observed_at=NOW) for d in documents]
    run = RecordRun(status=FlowRunStatus.SUCCEEDED, prepared=prepared, writer=writer)
    batch = SilverBatch("taxii-cti", "events", NOW)
    async with system() as session, session.begin():
        await store.commit(session, notebook(), batch, run, started_at=NOW, ended_at=NOW)


async def queued(owner: async_sessionmaker[AsyncSession]) -> list[tuple[int, dict[str, str]]]:
    async with owner() as session:
        rows = await session.execute(JOBS, {"key": trigger.queueing_lock("cti-mock")})
        found = []
        for job_id, args, lock in rows:
            assert lock == trigger.TASK_LOCK
            found.append((int(job_id), dict(args)))
        return found


async def work(owner: async_sessionmaker[AsyncSession], job_id: int, args: dict[str, str]) -> None:
    """What the worker does with the job: run the task, mark the job done."""
    await tasks.indicators_now(**args)
    async with owner() as session, session.begin():
        await session.execute(
            text("UPDATE procrastinate_jobs SET status = 'succeeded' WHERE id = :id"),
            {"id": job_id},
        )


def test_only_the_taxii_sources_indicator_rows_queue_a_sync() -> None:
    rows: list[tuple[str, dict[str, JsonValue]]] = [
        ("cti_indicators", {"instanceId": "cti-mock"}),
        ("cti_indicators", {"instanceId": "cti-mock"}),
        ("cti_indicators", {"instanceId": "cti-opencti"}),
        ("cti_reports", {"instanceId": "cti-isac"}),
        ("cti_indicators", {"instanceId": "Not An Instance"}),
    ]
    assert trigger.instances_of("taxii-cti", rows) == ["cti-mock", "cti-opencti"]
    assert trigger.instances_of("threat-intel", rows) == []


async def test_two_silver_runs_queue_one_sync_of_the_instance(
    owner: async_sessionmaker[AsyncSession],
    system: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with owner() as session, session.begin():
        await session.execute(text("DELETE FROM procrastinate_jobs"))
    await commit_silver(system, [row(OTHER, OTHER_ENTITY)], monkeypatch)
    await commit_silver(system, [row(OTHER, OTHER_ENTITY, T0 + timedelta(hours=1))], monkeypatch)
    jobs = await queued(owner)
    assert [args for _, args in jobs] == [{"instance_id": "cti-mock"}]


async def test_after_the_silver_run_that_revokes_it_the_indicator_no_longer_matches(
    owner: async_sessionmaker[AsyncSession],
    system: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only the instance in force is live (AN-038): demo version 2 names cti-mock. The
    revocation's job is queued by the Silver commit; the schedule is never asked."""
    async with owner() as session, session.begin():
        await session.execute(text("DELETE FROM procrastinate_jobs"))
    tasks.configure(system, clock=lambda: NOW, in_force=in_force(demo_v2()))
    try:
        await commit_silver(system, [row(STIX, ENTITY)], monkeypatch)
        ((job, args),) = await queued(owner)
        await work(owner, job, args)
        assert matches(await attributes(owner, ENTITY), ENTITY)
        revoked = row(STIX, ENTITY, NOW - timedelta(minutes=1), revoked=True)
        await commit_silver(system, [revoked], monkeypatch)
        ((job, args),) = await queued(owner)
        await work(owner, job, args)
        assert not matches(await attributes(owner, ENTITY), ENTITY)
    finally:
        tasks.configure(None)


async def test_a_triggered_job_refuses_what_is_not_an_instance_id() -> None:
    with pytest.raises(ValueError, match="instance"):
        await tasks.indicators_now("Not An Instance")
