"""AN-101: an analyst's action run never waits behind the worker's periodic jobs.

The API's deferral (``vibesoar_api.kernel.queue``) and the worker's
(``vibesoar_worker.actions.tasks.defer_execution``) share one definition of the task, queue,
queueing lock and priority. On a scratch database with a waiting job of every periodic task
queued first, each deferral's job is the next one the worker fetches, and it starts in the
actions loop while the main loop is held by a periodic job. A request that rolls back leaves
no job: the job exists exactly when the run does.
"""

import asyncio
import uuid
from collections.abc import Iterator
from typing import Final

import pytest
from procrastinate import App
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from vibesoar_api.kernel import queue
from vibesoar_worker.actions import tasks
from vibesoar_worker.actions.loop import run_worker_loops
from vibesoar_worker.app import app as worker_app

from .queue_scratch import (
    DEFERRALS,
    SCHEDULED,
    empty_queue,
    queue_periodic_backlog,
    scratch_queue_database,
    worker_on,
)

START_BUDGET_SECONDS: Final = 5.0
"""The acceptance bound for the dry run's wait; without the actions loop the run would not
start before the periodic job holding the main loop is released."""


class RequestRefusedError(Exception):
    """The request fails after the deferral, so its transaction rolls back."""


@pytest.fixture(scope="module")
def conninfo() -> Iterator[str]:
    with scratch_queue_database("an101") as url:
        yield url


@pytest.fixture
def database(conninfo: str) -> str:
    empty_queue(conninfo)
    return conninfo


def test_the_api_and_the_worker_share_one_definition() -> None:
    run_id = uuid.uuid4()
    assert queue.EXECUTE_RUN_TASK == tasks.TASK_NAME == tasks.execute_action_run.name
    assert queue.ACTIONS_QUEUE == tasks.QUEUE == tasks.execute_action_run.queue
    assert queue.ACTION_RUN_PRIORITY == tasks.PRIORITY == tasks.execute_action_run.priority
    assert queue.action_run_lock(run_id) == tasks.queueing_lock(run_id) == f"action-run:{run_id}"


def test_action_runs_outrank_every_other_task_of_the_worker() -> None:
    others = [task for name, task in worker_app.tasks.items() if name != tasks.TASK_NAME]
    assert others
    assert max(task.priority for task in others) < queue.PERSON_WAITS_PRIORITY
    assert queue.PERSON_WAITS_PRIORITY < queue.ACTION_RUN_PRIORITY
    scheduled = {periodic.task.name for periodic in SCHEDULED.values()}
    assert tasks.TASK_NAME not in scheduled


@pytest.mark.parametrize("deferral", sorted(DEFERRALS))
async def test_after_a_periodic_backlog_the_run_is_the_next_job(
    database: str, deferral: str
) -> None:
    run_id = uuid.uuid4()
    async with worker_on(database) as app:
        backlog = await queue_periodic_backlog(app)
        assert len(backlog) >= len(SCHEDULED) > 10
        await DEFERRALS[deferral](database, run_id)
        worker_id = await app.job_manager.register_worker()
        job = await app.job_manager.fetch_job(queues=None, worker_id=worker_id)
    assert job is not None
    assert (job.task_name, job.queue, job.queueing_lock, job.priority, job.task_kwargs) == (
        tasks.TASK_NAME,
        tasks.QUEUE,
        tasks.queueing_lock(run_id),
        tasks.PRIORITY,
        {"run_id": str(run_id)},
    )


async def _hold_every_backlog_job(
    app: App, names: list[str], monkeypatch: pytest.MonkeyPatch
) -> tuple[asyncio.Event, asyncio.Event]:
    running, release = asyncio.Event(), asyncio.Event()

    async def periodic_work(*args: object, **kwargs: object) -> None:
        del args, kwargs
        running.set()
        await release.wait()

    for name in set(names):
        monkeypatch.setattr(app.tasks[name], "func", periodic_work)
    return running, release


@pytest.mark.parametrize("deferral", sorted(DEFERRALS))
async def test_the_run_starts_in_its_own_loop_while_the_main_loop_is_busy(
    database: str, deferral: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_id = uuid.uuid4()
    started = asyncio.Event()
    executed: list[str] = []

    async def execute(*args: object, **kwargs: object) -> None:
        del args
        executed.append(str(kwargs["run_id"]))
        started.set()

    async with worker_on(database) as app:
        backlog = await queue_periodic_backlog(app)
        running, release = await _hold_every_backlog_job(app, backlog, monkeypatch)
        monkeypatch.setattr(tasks.execute_action_run, "func", execute)
        loops = asyncio.create_task(run_worker_loops(app, worker_middleware=[]))
        try:
            await asyncio.wait_for(running.wait(), START_BUDGET_SECONDS)
            await DEFERRALS[deferral](database, run_id)
            await asyncio.wait_for(started.wait(), START_BUDGET_SECONDS)
            assert not release.is_set()
        finally:
            release.set()
            loops.cancel()
            with pytest.raises(asyncio.CancelledError):
                await loops
    assert executed == [str(run_id)]


async def _defer_then_refuse(session: AsyncSession, run_id: uuid.UUID) -> None:
    async with session.begin():
        await queue.defer_with_procrastinate(session, run_id)
        raise RequestRefusedError


async def test_a_rolled_back_request_leaves_no_job(database: str) -> None:
    engine = create_async_engine(
        make_url(database)
        .set(drivername="postgresql+psycopg")
        .render_as_string(hide_password=False)
    )
    run_id = uuid.uuid4()
    try:
        async with async_sessionmaker(engine)() as session:
            with pytest.raises(RequestRefusedError):
                await _defer_then_refuse(session, run_id)
            count = await session.scalar(
                text("SELECT count(*) FROM procrastinate_jobs WHERE queueing_lock = :lock"),
                {"lock": queue.action_run_lock(run_id)},
            )
    finally:
        await engine.dispose()
    assert count == 0


async def test_a_second_deferral_of_a_waiting_run_adds_no_job(database: str) -> None:
    run_id = uuid.uuid4()
    async with worker_on(database) as app:
        for deferral in sorted(DEFERRALS):
            await DEFERRALS[deferral](database, run_id)
        rows = await app.connector.execute_query_all_async(
            "SELECT id FROM procrastinate_jobs WHERE queueing_lock = %(lock)s",
            lock=tasks.queueing_lock(run_id),
        )
    assert len(rows) == 1
