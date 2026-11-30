"""Procrastinate tasks of canaries (queue ``canary``).

``vibesoar.canary.schedule`` every 15 minutes (``CANARY_INTERVAL_MINUTES``) starts one
run per subject; ``vibesoar.canary.watch`` every 10 s starts the canaries due after a
promotion or rollback and advances the running ones. Both hold a lock, so they never
overlap; neither waits for PROD inside the task (a run is a state machine in its row).

**One job per record canary (AN-104).** A record canary's advance starts PROD's Silver
version in a fresh sandboxed kernel (0.6 to 1 s each on the PC, about twice that on
knots-test) and, for Gold, the Gold version in a fresh kernel; the watch advanced all of
them one after another in its single job (26 s on knots-test after the schedule), and every
other job of the main loop waited behind it. The watch now defers
``vibesoar.canary.advance`` for each running record canary instead:

- its queueing lock and its lock are :func:`advance_lock` of the run: at most one job waits
  per run, and two jobs of one run never run at once (one writer per run);
- its priority is :data:`ADVANCE_PRIORITY`, below every other job, so a poller deferred
  meanwhile is fetched first and waits behind at most one canary;
- the job is the advance the watch made before (:meth:`CanaryService.advance`): the same
  steps, checks, verdicts, evidence and audit record. A job that fails, or that a dead
  worker leaves behind (the stalled-job recovery, FT-092, fails it like any task it does
  not list), frees its lock, and the next watch defers the canary again.
"""

import uuid
from typing import Final

from procrastinate import exceptions

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.content_tests import CANARY_INTERVAL_MINUTES
from vibesoar_contracts.ids import Uuid
from vibesoar_worker.app import app
from vibesoar_worker.canary import integrity, runtime

QUEUE: Final = "canary"
SCHEDULE_TASK = "vibesoar.canary.schedule"
WATCH_TASK = "vibesoar.canary.watch"
SCHEDULE_LOCK = "canary-schedule"
WATCH_LOCK = "canary-watch"


@app.periodic(
    cron=f"*/{CANARY_INTERVAL_MINUTES} * * * *",
    periodic_id="canary-schedule",
    queueing_lock=SCHEDULE_LOCK,
)
@app.task(name=SCHEDULE_TASK, queue=QUEUE, lock=SCHEDULE_LOCK)
async def schedule_canaries(timestamp: int) -> None:
    del timestamp
    await (await runtime.get_service()).schedule()


ADVANCE_TASK: Final = "vibesoar.canary.advance"
ADVANCE_PRIORITY: Final = -10
"""Below every other job of the worker (AN-104). Procrastinate fetches the highest priority
first: an action run (``ACTION_RUN_PRIORITY`` 100, ``vibesoar_api.kernel.queue``, AN-101),
then a job a person waits for (``PERSON_WAITS_PRIORITY`` 50), then the periodic work at
procrastinate's default 0 (the detection and signal pollers among it), and only then a
record canary's advance. A canary is a background check, and a late job judges with the
same checks: each record step's work (the testing tick, PROD's Silver or Gold run) runs
right before its check in the same job, so lateness alone fails no record step; the run's
timeout applies as before."""


class AdvanceJob(ContractModel):
    """The job payload, validated when it comes off the queue."""

    run_id: Uuid


def advance_lock(run_id: uuid.UUID) -> str:
    """The queueing lock and the lock of one run's advance jobs."""
    return f"canary-run-{run_id}"


@app.periodic(cron="* * * * * */10", periodic_id="canary-watch", queueing_lock=WATCH_LOCK)
@app.task(name=WATCH_TASK, queue=QUEUE, lock=WATCH_LOCK)
async def watch_canaries(timestamp: int) -> None:
    del timestamp
    await (await runtime.get_service()).watch(defer_advance)


@app.task(name=ADVANCE_TASK, queue=QUEUE, priority=ADVANCE_PRIORITY)
async def advance_canary(run_id: str) -> None:
    job = AdvanceJob(run_id=run_id)
    await (await runtime.get_service()).advance(uuid.UUID(job.run_id))


async def defer_advance(run_id: uuid.UUID) -> bool:
    """Queue one advance of a record canary; ``False`` when one already waits for it."""
    lock = advance_lock(run_id)
    try:
        await advance_canary.configure(lock=lock, queueing_lock=lock).defer_async(
            run_id=str(run_id)
        )
    except exceptions.AlreadyEnqueued:
        return False
    return True


INTEGRITY_TASK = "vibesoar.canary.integrity"
INTEGRITY_LOCK = "canary-integrity"


@app.periodic(cron="*/5 * * * *", periodic_id="canary-integrity", queueing_lock=INTEGRITY_LOCK)
@app.task(name=INTEGRITY_TASK, queue=QUEUE, lock=INTEGRITY_LOCK)
async def check_integrity(timestamp: int) -> None:
    """LR-5 / LR-12: report test-data markers that do not hold together."""
    del timestamp
    await integrity.sweep((await runtime.get_service()).sessions)
