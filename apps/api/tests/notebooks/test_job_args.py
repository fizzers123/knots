"""The jobs the notebook life cycle queues bind to the worker's tasks (NB-016): the keys
of each job's args are the keyword arguments of the task of its name, and a runs job names
its notebook. A mismatch makes procrastinate fail every job (``unexpected keyword
argument``), so no notebook is ever tested, deployed or promoted on a live stack."""

import inspect
import json
from collections.abc import Callable, Coroutine

import httpx
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebooks import sync as notebook_sync
from vibesoar_worker.capability_data import tasks as gold_tasks
from vibesoar_worker.notebooks import jobs

from .conftest import JUSTIFICATION, Caller, Repo
from .content import GOLD, INTAKE, SILVER
from .helpers import flow_to_prod, flow_to_test, sync, to_test

TASKS: dict[
    str,
    Callable[[str, list[str]], Coroutine[object, object, None]]
    | Callable[[str, int], Coroutine[object, object, None]]
    | Callable[[str, str, int, str, str, str], Coroutine[object, object, None]],
] = {
    notebook_sync.TEST_TASK: jobs.test_version_task,
    notebook_sync.RUN_TESTS_TASK: jobs.run_tests_task,
    notebook_sync.SCENARIO_TASK: jobs.run_scenarios_task,
    notebook_sync.PIPELINE_TASK: jobs.run_test_pipeline_task,
    notebook_sync.EQUIVALENCE_TASK: gold_tasks.gold_equivalence_task,
}


SEEN: set[str] = set()
"""The task names bound so far; the last test checks every task of ``TASKS`` was seen."""


async def bind_queued(session: AsyncSession) -> set[str]:
    """Bind every queued notebook job's args to the worker task of its name; a mismatch
    raises ``TypeError``."""
    found = list(
        await session.execute(
            text(
                "SELECT task_name, args FROM procrastinate_jobs WHERE queue_name = :queue"
            ).bindparams(queue=notebook_sync.QUEUE)
        )
    )
    names: set[str] = set()
    for name, args in found:
        task = TASKS.get(name)
        assert task is not None, name
        values = args if isinstance(args, dict) else json.loads(args)
        inspect.signature(task).bind(**values)
        if "run_ids" in values:
            assert "/" in values["notebook_id"], "a runs job names its notebook"
        names.add(name)
    SEEN.update(names)
    return names


async def test_the_synced_versions_jobs_bind_to_the_worker_tasks(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    del repo
    answer = await sync(client)
    assert answer["refused"] == []
    names = await bind_queued(session)
    assert names >= {notebook_sync.TEST_TASK, notebook_sync.RUN_TESTS_TASK}


async def test_a_flow_deploys_jobs_bind_to_the_worker_tasks(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    await flow_to_test(client, session, caller, SILVER)
    names = await bind_queued(session)
    assert notebook_sync.PIPELINE_TASK in names


async def test_a_request_deploys_jobs_bind_to_the_worker_tasks(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    del legacy
    await to_test(client, session, caller, INTAKE)
    names = await bind_queued(session)
    assert {notebook_sync.SCENARIO_TASK, notebook_sync.RUN_TESTS_TASK} <= names


async def test_an_equivalence_run_job_binds_to_the_worker_task(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    version = await flow_to_prod(client, session, caller, GOLD)
    caller.use("admin1")
    started = await client.post(
        "/capabilities/detection/equivalence-runs",
        json={"goldVersion": version, "justification": JUSTIFICATION},
    )
    assert started.status_code == 202, started.text
    names = await bind_queued(session)
    assert notebook_sync.EQUIVALENCE_TASK in names
    assert gold_tasks.QUEUE == notebook_sync.QUEUE


def test_every_worker_task_was_bound() -> None:
    """Runs after the tests above (file order): each task name was seen at least once."""
    assert set(TASKS) <= SEEN, sorted(set(TASKS) - SEEN)
