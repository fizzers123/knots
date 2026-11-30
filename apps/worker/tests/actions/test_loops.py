"""AN-101: the worker's two queue loops (``vibesoar_worker.actions.loop``).

The loops' options and their lifecycle, with the workers replaced by stand-ins: the main
loop keeps procrastinate's defaults and the signal handlers, the actions loop takes only the
``actions`` queue; both get the worker middleware; a stopped main loop stops the actions
loop, and an actions loop that ends on its own stops the main loop and fails the process.
The database end to end (a periodic backlog, both deferrals) is
``apps/api/tests/kernel/test_action_runs_first.py``.
"""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Final

import procrastinate
import pytest
from procrastinate.job_context import JobContext
from procrastinate.testing import InMemoryConnector
from procrastinate.worker import Worker

from vibesoar_worker.actions import loop
from vibesoar_worker.actions.tasks import QUEUE

LOOP_COUNT: Final = 2
START_SECONDS: Final = 5.0


async def passthrough(
    call_next: Callable[[], Awaitable[object]], context: JobContext, worker: Worker
) -> object:
    del context, worker
    return await call_next()


@dataclass
class Loops:
    """Stand-ins for ``run_worker_async``: each waits until told to end, or until cancelled."""

    calls: dict[str, dict[str, object]] = field(default_factory=dict)
    end: dict[str, asyncio.Event] = field(default_factory=dict)
    cancelled: list[str] = field(default_factory=list)
    failure: dict[str, BaseException] = field(default_factory=dict)
    both_running: asyncio.Event = field(default_factory=asyncio.Event)

    async def run_worker_async(self, **options: object) -> None:
        name = str(options["name"])
        self.calls[name] = options
        if len(self.calls) == LOOP_COUNT:
            self.both_running.set()
        ending = self.end.setdefault(name, asyncio.Event())
        try:
            await ending.wait()
        except asyncio.CancelledError:
            self.cancelled.append(name)
            raise
        if name in self.failure:
            raise self.failure[name]

    async def started(self) -> None:
        await asyncio.wait_for(self.both_running.wait(), START_SECONDS)


@pytest.fixture
def stand_ins(monkeypatch: pytest.MonkeyPatch) -> tuple[procrastinate.App, Loops]:
    app = procrastinate.App(connector=InMemoryConnector())
    loops = Loops()
    monkeypatch.setattr(app, "run_worker_async", loops.run_worker_async)
    return app, loops


async def test_the_actions_loop_takes_only_the_actions_queue(
    stand_ins: tuple[procrastinate.App, Loops],
) -> None:
    app, loops = stand_ins
    running = asyncio.create_task(loop.run_worker_loops(app, worker_middleware=[passthrough]))
    await loops.started()
    loops.end[loop.MAIN_LOOP].set()
    await running
    assert loops.calls[loop.MAIN_LOOP] == {
        "name": loop.MAIN_LOOP,
        "worker_middleware": [passthrough],
    }
    assert loops.calls[loop.ACTIONS_LOOP] == {
        "queues": [QUEUE],
        "name": loop.ACTIONS_LOOP,
        "concurrency": 1,
        "fetch_job_polling_interval": loop.POLL_SECONDS,
        "install_signal_handlers": False,
        "worker_middleware": [passthrough],
    }
    assert QUEUE == "actions"
    assert loop.POLL_SECONDS <= 1.0


async def test_a_stopped_main_loop_stops_the_actions_loop(
    stand_ins: tuple[procrastinate.App, Loops],
) -> None:
    app, loops = stand_ins
    running = asyncio.create_task(loop.run_worker_loops(app, worker_middleware=[]))
    await loops.started()
    loops.end[loop.MAIN_LOOP].set()
    await running
    assert loops.cancelled == [loop.ACTIONS_LOOP]


async def test_an_actions_loop_that_ends_on_its_own_fails_the_process(
    stand_ins: tuple[procrastinate.App, Loops],
) -> None:
    app, loops = stand_ins
    running = asyncio.create_task(loop.run_worker_loops(app, worker_middleware=[]))
    await loops.started()
    loops.end[loop.ACTIONS_LOOP].set()
    with pytest.raises(loop.WorkerLoopStoppedError) as stopped:
        await running
    assert stopped.value.loop_name == loop.ACTIONS_LOOP
    assert loops.cancelled == [loop.MAIN_LOOP]


async def test_a_failed_loop_raises_its_error_after_stopping_the_other(
    stand_ins: tuple[procrastinate.App, Loops],
) -> None:
    app, loops = stand_ins
    loops.failure[loop.MAIN_LOOP] = OSError("listener lost")
    running = asyncio.create_task(loop.run_worker_loops(app, worker_middleware=[]))
    await loops.started()
    loops.end[loop.MAIN_LOOP].set()
    with pytest.raises(OSError, match="listener lost"):
        await running
    assert loops.cancelled == [loop.ACTIONS_LOOP]


async def test_a_cancelled_worker_stops_both_loops(
    stand_ins: tuple[procrastinate.App, Loops],
) -> None:
    app, loops = stand_ins
    running = asyncio.create_task(loop.run_worker_loops(app, worker_middleware=[]))
    await loops.started()
    running.cancel()
    with pytest.raises(asyncio.CancelledError):
        await running
    assert sorted(loops.cancelled) == sorted([loop.MAIN_LOOP, loop.ACTIONS_LOOP])
