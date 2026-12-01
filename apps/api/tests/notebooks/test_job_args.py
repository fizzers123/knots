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
from .helpers import flow_to_prod, flow_to_test, registered, sync, to_test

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
    return names


async def synced(
    client: httpx.AsyncClient, session: AsyncSession
) -> tuple[set[str], dict[str, object]]:
    answer = await sync(client)
    assert answer["refused"] == []
    return await bind_queued(session), answer


async def flow_deployed(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, number: int | None = None
) -> set[str]:
    await flow_to_test(client, session, caller, SILVER, number=number)
    return await bind_queued(session)


async def request_deployed(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, number: int | None = None
) -> set[str]:
    await to_test(client, session, caller, INTAKE, number=number)
    return await bind_queued(session)


async def equivalence_started(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, number: int | None = None
) -> set[str]:
    version = await flow_to_prod(client, session, caller, GOLD, number=number)
    caller.use("admin1")
    started = await client.post(
        "/capabilities/detection/equivalence-runs",
        json={"goldVersion": version, "justification": JUSTIFICATION},
    )
    assert started.status_code == 202, started.text
    return await bind_queued(session)


async def test_the_synced_versions_jobs_bind_to_the_worker_tasks(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo
) -> None:
    del repo
    names, _ = await synced(client, session)
    assert names >= {notebook_sync.TEST_TASK, notebook_sync.RUN_TESTS_TASK}


async def test_a_flow_deploys_jobs_bind_to_the_worker_tasks(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    names = await flow_deployed(client, session, caller)
    assert notebook_sync.PIPELINE_TASK in names


async def test_a_request_deploys_jobs_bind_to_the_worker_tasks(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, legacy: list[str]
) -> None:
    del legacy
    names = await request_deployed(client, session, caller)
    assert {notebook_sync.SCENARIO_TASK, notebook_sync.RUN_TESTS_TASK} <= names


async def test_an_equivalence_run_job_binds_to_the_worker_task(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller
) -> None:
    names = await equivalence_started(client, session, caller)
    assert notebook_sync.EQUIVALENCE_TASK in names
    assert gold_tasks.QUEUE == notebook_sync.QUEUE


async def test_every_worker_task_was_bound(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    legacy: list[str],
) -> None:
    """Each task name is bound by a job of one of the four paths above. The test takes
    them itself, on one database: ``make py-test`` spreads a file's tests over its workers
    (``--dist load``), so a set filled by the tests above is empty on another worker
    (AN-121). One sync registers every notebook, so the three deploys take the versions
    it registered."""
    del repo, legacy
    names, answer = await synced(client, session)
    [silver] = registered(answer, SILVER)
    [intake] = registered(answer, INTAKE)
    [gold] = registered(answer, GOLD)
    seen = (
        names
        | await flow_deployed(client, session, caller, silver)
        | await request_deployed(client, session, caller, intake)
        | await equivalence_started(client, session, caller, gold)
    )
    assert set(TASKS) <= seen, sorted(set(TASKS) - seen)
