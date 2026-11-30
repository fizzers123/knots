"""The worker's queue loops: the action runs in a loop of their own (AN-101).

An analyst waits for an action run and its dry-run preview during an incident (NFR-12,
NFR-16). In one loop with procrastinate's concurrency 1 the run waited for every job ahead of
it, and with a priority alone it still waits for the job that is running: a ``canary.watch``
right after the 15-minute schedule took 26 s on knots-test. So :func:`run_worker_loops` runs
two procrastinate workers of the same app in this process:

- the **main loop**: every queue and the signal handlers, exactly as before. The action runs'
  priority (:data:`vibesoar_worker.actions.tasks.PRIORITY`) puts them first here too;
- the **actions loop**: only the ``actions`` queue, one run at a time (:data:`CONCURRENCY`),
  LISTEN/NOTIFY with a poll every :data:`POLL_SECONDS` as the backstop.

Each is a full procrastinate worker: its own registration and heartbeat (so the stalled-job
recovery, FT-092, sees both), and its side tasks watched, so a failed heartbeat or listener
stops it. Each also runs procrastinate's periodic deferrer, as two worker containers would:
``procrastinate_periodic_defers`` takes one deferral per task and tick (``ON CONFLICT DO
NOTHING``), so the second deferrer adds no job and no error line. A worker without periodic
tasks would stop watching its side tasks when its deferrer returns, so the loop keeps it.

A run therefore waits at most for the action run the actions loop is running, never for
periodic work, however much the platform takes on. The main loop takes a run too when it is
free first, so up to two runs execute at once in this process, as with two worker
containers; the conditional claim (``queued -> running``) executes each run once. Every job
of both loops goes through the same worker middleware (one configuration snapshot per job,
AN-049). Nothing about a run changes: the job
is the one the request deferred, with its queueing lock; the claim, idempotency, four-eyes and
blast-radius checks are in :class:`~vibesoar_worker.actions.service.ActionService`.

Both loops end together: a stop signal stops the main loop, which then stops the actions loop
after its running job (procrastinate's graceful stop on cancel). A loop that ends on its own
(a failed side task) stops the other and raises :class:`WorkerLoopStoppedError`, so the
process exits non-zero and the container restarts.
"""

import asyncio
from collections.abc import Sequence
from typing import Final

import procrastinate
import structlog
from procrastinate.middleware import WorkerMiddleware

from vibesoar_worker.actions.tasks import QUEUE

log = structlog.get_logger("vibesoar.actions")

MAIN_LOOP: Final = "worker"
ACTIONS_LOOP: Final = "actions"
CONCURRENCY: Final = 1
"""One action run at a time in this loop, as the single loop ran them before."""
POLL_SECONDS: Final = 1.0
"""The backstop when a notification is lost: a run waits at most this long for the fetch."""


class WorkerLoopStoppedError(RuntimeError):
    """A queue loop ended without a stop request; the process must restart."""

    def __init__(self, loop_name: str) -> None:
        super().__init__(f"the {loop_name} loop stopped")
        self.loop_name = loop_name


async def run_worker_loops(
    app: procrastinate.App, *, worker_middleware: Sequence[WorkerMiddleware]
) -> None:
    """Run the main loop and the actions loop until a stop signal ends the main loop."""
    middleware = list(worker_middleware)
    main = asyncio.create_task(
        app.run_worker_async(name=MAIN_LOOP, worker_middleware=middleware), name=MAIN_LOOP
    )
    actions = asyncio.create_task(
        app.run_worker_async(
            queues=[QUEUE],
            name=ACTIONS_LOOP,
            concurrency=CONCURRENCY,
            fetch_job_polling_interval=POLL_SECONDS,
            install_signal_handlers=False,
            worker_middleware=middleware,
        ),
        name=ACTIONS_LOOP,
    )
    loops = (main, actions)
    try:
        await asyncio.wait(loops, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for loop in loops:
            if not loop.done():
                loop.cancel()
        outcomes = await asyncio.gather(*loops, return_exceptions=True)
    for outcome in outcomes:
        if isinstance(outcome, BaseException) and not isinstance(outcome, asyncio.CancelledError):
            raise outcome
    if actions.done() and not actions.cancelled():
        log.error("worker.loop_stopped", loop=ACTIONS_LOOP)
        raise WorkerLoopStoppedError(ACTIONS_LOOP)
