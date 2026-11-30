"""The commit of a ``taxii-cti`` Silver run that wrote CTI report rows queues the advisory
step of their instance (AN-033, ``silver_records.store.commit`` with contract diff 2), and
that job alone creates the advisory: the schedule is never asked."""

import json
from typing import Final

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.datasets import RecordLayer
from vibesoar_contracts.flows import FlowRunStatus
from vibesoar_contracts.notebooks import NotebookMeta
from vibesoar_layers.datasets import RecordWriter
from vibesoar_worker.cti_advisories import tasks, trigger
from vibesoar_worker.flows import store as flow_store
from vibesoar_worker.silver_records import store
from vibesoar_worker.silver_records.batch import SilverBatch
from vibesoar_worker.silver_records.catalog import RecordNotebook
from vibesoar_worker.silver_records.runner import RecordRun

from .support import NOTEBOOK, NOW, advisories, collections, served, service, silver

JOBS: Final = text(
    "SELECT args FROM procrastinate_jobs WHERE queueing_lock = :key AND status = 'todo'"
)


async def test_the_silver_commit_queues_the_step_and_its_job_creates_the_advisory(
    owner: async_sessionmaker[AsyncSession],
    system: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def no_flow_run(*_args: object, **_kwargs: object) -> None:
        """The flow_runs row needs the flow's registration, not under test."""
        return None

    monkeypatch.setattr(flow_store, "insert_run", no_flow_run)
    meta = NotebookMeta.model_validate(
        {
            "kind": "silver",
            "capability": "detection",
            "source": "taxii-cti",
            "inputs": [{"dataset": "bronze.taxii-cti"}],
            "outputs": ["silver.cti_indicators", "silver.cti_reports"],
        }
    )
    notebook = RecordNotebook(NOTEBOOK, "detection--silver-taxii-cti", 1, b"{}", meta)
    writer = RecordWriter(
        layer=RecordLayer.SILVER,
        notebook_id=NOTEBOOK,
        notebook_version=1,
        outputs=["silver.cti_reports"],
        source="taxii-cti",
    )
    documents: list[dict[str, JsonValue]] = [
        json.loads(r.model_dump_json(by_alias=True))
        for r in silver(await served(service(), "standard"), "standard")
    ]
    prepared = [writer.prepare("silver.cti_reports", d, observed_at=NOW) for d in documents]
    run = RecordRun(status=FlowRunStatus.SUCCEEDED, prepared=prepared, writer=writer)
    async with system() as session, session.begin():
        await store.commit(
            session,
            notebook,
            SilverBatch("taxii-cti", "events", NOW),
            run,
            started_at=NOW,
            ended_at=NOW,
        )
    async with owner() as session:
        jobs = list(await session.scalars(JOBS, {"key": trigger.queueing_lock("cti-mock")}))
    assert [dict(a) for a in jobs] == [{"instance_id": "cti-mock"}]
    tasks.configure(system, clock=lambda: NOW, collections=lambda: collections("standard"))
    await tasks.advisories_now("cti-mock")
    assert len(await advisories(owner)) == 1
