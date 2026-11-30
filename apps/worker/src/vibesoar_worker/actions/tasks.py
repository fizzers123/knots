"""Procrastinate task that executes action runs, with retries and exponential backoff.

An analyst waits for every action run and its dry run (AN-101, NFR-12, NFR-16): the task
carries :data:`PRIORITY`, above every periodic job, and runs in a loop of its own
(:mod:`vibesoar_worker.actions.loop`). The API defers the same task by name
(``vibesoar_api.kernel.queue``) with the same queue, queueing lock and priority; a test pins
them equal.
"""

import contextlib
from typing import Final
from uuid import UUID

import procrastinate
from procrastinate import JobContext, RetryStrategy

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.ids import Uuid
from vibesoar_worker.actions import runtime
from vibesoar_worker.actions.errors import RetryableActionError
from vibesoar_worker.app import app

TASK_NAME: Final = "vibesoar.actions.execute_run"
"""Stable name: other processes (the API) may defer it by name."""
QUEUE: Final = "actions"
PRIORITY: Final = 100
"""Above every periodic job (procrastinate's default 0): the fetch takes the highest first."""
MAX_RETRIES = 4
"""So at most five attempts per run."""
BACKOFF_BASE_SECONDS = 2
"""Waits 2, 4, 8 and 16 seconds between attempts."""

RETRY_STRATEGY = RetryStrategy(
    max_attempts=MAX_RETRIES,
    exponential_wait=BACKOFF_BASE_SECONDS,
    retry_exceptions={RetryableActionError},
)


class ExecuteRunJob(ContractModel):
    """The job payload, validated when it comes off the queue."""

    run_id: Uuid


def is_final_attempt(previous_attempts: int) -> bool:
    return previous_attempts >= MAX_RETRIES


def queueing_lock(run_id: UUID) -> str:
    """At most one waiting job per run."""
    return f"action-run:{run_id}"


@app.task(name=TASK_NAME, queue=QUEUE, priority=PRIORITY, retry=RETRY_STRATEGY, pass_context=True)
async def execute_action_run(context: JobContext, run_id: str) -> None:
    job = ExecuteRunJob(run_id=run_id)
    attempts = context.job.attempts if context.job is not None else 0
    service = await runtime.get_service(defer_execution)
    await service.execute_run(UUID(job.run_id), final_attempt=is_final_attempt(attempts))


async def defer_execution(run_id: UUID) -> None:
    """Queue a run. The queueing lock keeps at most one waiting job per run."""
    with contextlib.suppress(procrastinate.exceptions.AlreadyEnqueued):
        await execute_action_run.configure(queueing_lock=queueing_lock(run_id)).defer_async(
            run_id=str(run_id)
        )
