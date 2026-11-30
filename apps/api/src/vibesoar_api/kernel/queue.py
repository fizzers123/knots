"""Hand action runs to the worker (NFR-12).

The API has no queue worker of its own. It inserts the Procrastinate job for the worker
task ``vibesoar.actions.execute_run`` in the request's transaction, with the same
queueing lock ``action-run:<id>`` the worker uses, so the job exists exactly when the
run does.

**Quietly (AN-089).** Every deferral of the API goes through ``vibesoar_db.queueing``'s one
statement, the worker's too: it asks whether a job with the lock already waits before it
inserts, so a waiting job is never refused by the unique index and PostgreSQL logs no
``ERROR`` line for it. A lost race is still refused by the index, inside a savepoint.

**A person waits for it (AN-101).** An action run and its dry-run preview are what the
analyst waits for during an incident (NFR-12, NFR-16). The job carries
:data:`ACTION_RUN_PRIORITY`, above every periodic job (procrastinate's default 0): the
fetch takes the highest priority first, so no backlog of periodic work stands in front of
it. The worker also runs the ``actions`` queue in a loop of its own
(``vibesoar_worker.actions.loop``), so the run does not even wait for the periodic job
that is running. The worker's own deferral (``vibesoar_worker.actions.tasks``) uses the
same queue, lock and priority; ``tests/kernel/test_action_runs_first.py`` pins them equal.

:data:`PERSON_WAITS_PRIORITY` is the priority of the other jobs a request defers and a
page then polls (test runs a user starts, an attachment scan, an assessment): above the
periodic jobs, below the action runs, so containment stays first.
"""

from typing import Final, Protocol
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_db.queueing import defer_unless_queued

EXECUTE_RUN_TASK: Final = "vibesoar.actions.execute_run"
ACTIONS_QUEUE: Final = "actions"
ACTION_RUN_PRIORITY: Final = 100
"""Above every other job: procrastinate fetches the highest priority first (AN-101)."""
PERSON_WAITS_PRIORITY: Final = 50
"""A job a person waits for that is not an action run: above periodic work (0), below
:data:`ACTION_RUN_PRIORITY`."""


def action_run_lock(run_id: UUID) -> str:
    """The queueing lock: at most one waiting job per run."""
    return f"action-run:{run_id}"


class Deferrer(Protocol):
    """Queue the worker job for a run, in the caller's transaction."""

    async def __call__(self, session: AsyncSession, run_id: UUID) -> None: ...


async def defer_with_procrastinate(session: AsyncSession, run_id: UUID) -> None:
    """Insert the job like ``execute_action_run.defer_async`` does. A job that already
    waits for the run is fine."""
    await defer_unless_queued(
        session,
        queue=ACTIONS_QUEUE,
        task_name=EXECUTE_RUN_TASK,
        priority=ACTION_RUN_PRIORITY,
        queueing_lock=action_run_lock(run_id),
        args={"run_id": str(run_id)},
    )
