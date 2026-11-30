"""Procrastinate task that drives a playbook run until it is finished.

The job payload is the ``PlaybookRunRef`` (validated when it comes off the queue); it is
durable in ``procrastinate_jobs``, and the step states are derived from the action runs,
so no playbook table is needed. While a step is queued or running the task looks again
after ``POLL_RUNNING_SECONDS``, while it waits for approval after ``POLL_APPROVAL_SECONDS``.
"""

import contextlib

import procrastinate
from procrastinate import RetryStrategy
from sqlalchemy.exc import OperationalError

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.playbooks import PlaybookRun, PlaybookRunRef, PlaybookRunStatus
from vibesoar_worker.app import app
from vibesoar_worker.playbooks import runtime

TASK_NAME = "vibesoar.playbooks.advance"
QUEUE = "playbooks"
POLL_RUNNING_SECONDS = 2
POLL_APPROVAL_SECONDS = 30

RETRY_STRATEGY = RetryStrategy(
    max_attempts=4, exponential_wait=2, retry_exceptions={OperationalError, ConnectionError}
)


def next_poll_seconds(run: PlaybookRun) -> int | None:
    """Seconds until the next look, or None when the run is finished."""
    if run.status is PlaybookRunStatus.RUNNING:
        return POLL_RUNNING_SECONDS
    if run.status is PlaybookRunStatus.WAITING_FOR_APPROVAL:
        return POLL_APPROVAL_SECONDS
    return None


@app.task(name=TASK_NAME, queue=QUEUE, retry=RETRY_STRATEGY)
async def advance_playbook(ref: dict[str, JsonValue]) -> None:
    run_ref = PlaybookRunRef.model_validate(ref)
    engine = await runtime.get_engine()
    run = await engine.advance(run_ref)
    delay = next_poll_seconds(run)
    if delay is not None:
        await defer_advance(run_ref, delay_seconds=delay)


async def defer_advance(ref: PlaybookRunRef, *, delay_seconds: int = 0) -> None:
    """Queue a look at the run. The queueing lock keeps at most one waiting job per run."""
    with contextlib.suppress(procrastinate.exceptions.AlreadyEnqueued):
        await advance_playbook.configure(
            queueing_lock=f"playbook-run:{ref.id}", schedule_in={"seconds": delay_seconds}
        ).defer_async(ref=ref.model_dump(mode="json"))
