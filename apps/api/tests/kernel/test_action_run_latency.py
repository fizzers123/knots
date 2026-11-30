"""AN-101 benchmark: a dry run's wait in the queue under the periodic load of a homelab stack.

The knots-test evidence (2026-11-27): ``mail.block_sender``'s dry run was deferred at
09:15:12 UTC, 3 s into a 26 s ``canary.watch``, behind the decision notebooks and the other
periodic jobs, and started at 09:16:06. Here every periodic task of the worker has a waiting
job, each takes the time it took there (``canary.watch`` 26 s, a decision notebook 2 s, the
others 0.5 s), the dry run is deferred by the API 3 s into ``canary.watch``, and its wait is
read from procrastinate's own events (``deferred`` to ``started``), as on knots-test.
"""

import asyncio
import uuid
from collections.abc import Coroutine, Iterator, Mapping
from datetime import datetime
from typing import Final, Protocol

import pytest
from procrastinate import App

from vibesoar_worker.actions import tasks
from vibesoar_worker.actions.loop import run_worker_loops
from vibesoar_worker.canary.tasks import WATCH_TASK

from .queue_scratch import (
    defer_like_the_api,
    empty_queue,
    queue_periodic_backlog,
    scratch_queue_database,
    worker_on,
)

pytestmark = pytest.mark.benchmark

WAIT_BUDGET_SECONDS: Final = 5.0
"""The acceptance bound for the dry run's wait (AN-101)."""
WATCH_SECONDS: Final = 26.0
DECISION_SECONDS: Final = 2.0
OTHER_SECONDS: Final = 0.5
DEFERRED_INTO_WATCH_SECONDS: Final = 3.0
DECISION_TASKS: Final = "vibesoar.decisions."


class PeriodicWork(Protocol):
    def __call__(self, *args: object, **kwargs: object) -> Coroutine[None, None, None]: ...


@pytest.fixture
def database() -> Iterator[str]:
    with scratch_queue_database("an101_bench") as url:
        empty_queue(url)
        yield url


def duration_of(task_name: str) -> float:
    if task_name == WATCH_TASK:
        return WATCH_SECONDS
    if task_name.startswith(DECISION_TASKS):
        return DECISION_SECONDS
    return OTHER_SECONDS


async def wait_in_queue(app: App, lock: str) -> float:
    rows = await app.connector.execute_query_all_async(
        "SELECT e.type::text AS type, e.at FROM procrastinate_events e "
        "JOIN procrastinate_jobs j ON j.id = e.job_id WHERE j.queueing_lock = %(lock)s",
        lock=lock,
    )
    at: Mapping[str, datetime] = {str(row["type"]): row["at"] for row in rows}
    return (at["started"] - at["deferred"]).total_seconds()


async def test_the_dry_run_waits_under_five_seconds_behind_the_periodic_load(
    database: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_id = uuid.uuid4()
    watching, started, release = asyncio.Event(), asyncio.Event(), asyncio.Event()

    def periodic_work(task_name: str) -> PeriodicWork:
        async def work(*args: object, **kwargs: object) -> None:
            del args, kwargs
            if task_name == WATCH_TASK:
                watching.set()
            try:
                await asyncio.wait_for(release.wait(), duration_of(task_name))
            except TimeoutError:
                return

        return work

    async def dry_run(*args: object, **kwargs: object) -> None:
        del args, kwargs
        started.set()

    async with worker_on(database) as app:
        backlog = await queue_periodic_backlog(app)
        assert WATCH_TASK in backlog
        for name in set(backlog):
            monkeypatch.setattr(app.tasks[name], "func", periodic_work(name))
        monkeypatch.setattr(tasks.execute_action_run, "func", dry_run)
        loops = asyncio.create_task(run_worker_loops(app, worker_middleware=[]))
        try:
            await asyncio.wait_for(watching.wait(), WATCH_SECONDS)
            await asyncio.sleep(DEFERRED_INTO_WATCH_SECONDS)
            await defer_like_the_api(database, run_id)
            await asyncio.wait_for(started.wait(), WATCH_SECONDS)
            waited = await wait_in_queue(app, tasks.queueing_lock(run_id))
        finally:
            release.set()
            loops.cancel()
            with pytest.raises(asyncio.CancelledError):
                await loops
    assert waited < WAIT_BUDGET_SECONDS
