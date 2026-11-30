"""Recover the jobs a dead worker left ``doing`` (FT-092, NFR-12).

A worker that is killed mid-job (``docker compose up --force-recreate worker``, an
out-of-memory kill, a lost node) never finishes its job: the row stays ``doing`` and keeps
its ``lock``, so no later job with that lock is ever fetched. For ``vibesoar.signals.poll``
that means no source is polled again (FT-030 step 2c's slot run).

Procrastinate knows which jobs those are: every worker sends a heartbeat every
``update_heartbeat_interval`` (10 s) and is pruned after ``stalled_worker_timeout`` (30 s);
:meth:`JobManager.get_stalled_jobs` lists the ``doing`` jobs of workers whose heartbeat is
older than that, or that were pruned. :func:`recover` takes each of them, by its id:

- an **idempotent** task (:data:`IDEMPOTENT_TASKS`) is retried: back to ``todo`` with one
  more attempt, so it runs again and frees nothing it should not. When its queueing lock
  already has a waiting job (the next periodic run, deferred while it was stuck), that job
  is its retry: the stalled one is finished ``failed`` (``superseded``) so the waiting one
  takes the lock, as a ``todo`` copy beside it is refused by the queueing lock;
- **any other** task is finished ``failed`` and logged: it may have acted half-way (an
  action run, a notebook, a playbook), so a person or its own idempotency key decides,
  never a blind rerun. Deny by default: a task is idempotent only when it is listed.

Logs carry job ids, task names and the outcome only, never the job's arguments.
"""

from collections.abc import Collection
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

import structlog
from procrastinate import exceptions
from procrastinate.jobs import Job, Status
from procrastinate.manager import JobManager
from prometheus_client import Counter

log = structlog.get_logger("vibesoar.stalled_jobs")

HEARTBEAT_MAX_AGE_SECONDS: Final = 30.0
"""The heartbeat's maximum age: procrastinate's ``stalled_worker_timeout``, which the worker
runs with (``run_worker_async`` keeps the defaults: a heartbeat every 10 s, stalled after
30 s). ``test_recovery.py`` fails if procrastinate's default changes."""

TASK_NAME: Final = "vibesoar.stalled_jobs.recover"

IDEMPOTENT_TASKS: Final = frozenset(
    {
        "vibesoar.signals.poll",
        "vibesoar.detection.poll",
        "vibesoar.suppressions.sweep",
        TASK_NAME,
    }
)
"""The tasks a stalled job of which is retried. Everything else is failed (deny by default).

- ``vibesoar.signals.poll``: a cursor per source that never moves back; signals are stored
  by id, and a repeat is counted as a duplicate (``ON CONFLICT DO NOTHING``).
- ``vibesoar.detection.poll``: a lookback window over the provider's alerts; alerts and
  entities are upserts.
- ``vibesoar.suppressions.sweep``: rows claimed ``FOR UPDATE SKIP LOCKED``, one review per
  reference, one digest per day: overlapping sweeps never act twice.
- this recovery itself: it only reads the stalled jobs and finishes them by id.
"""


class Outcome(StrEnum):
    RETRIED = "retried"
    SUPERSEDED = "superseded"
    FAILED = "failed"
    SKIPPED = "skipped"
    """Another worker's recovery took the job first (its status changed meanwhile)."""


RECOVERED = Counter(
    "vibesoar_worker_stalled_jobs_total",
    "Jobs a dead worker left doing, per outcome of the recovery.",
    ["outcome"],
)


@dataclass(frozen=True)
class Recovered:
    job_id: int
    task_name: str
    outcome: Outcome


async def _waiting(manager: JobManager, queueing_lock: str) -> bool:
    found = await manager.list_jobs_async(queueing_lock=queueing_lock, status=Status.TODO.value)
    return any(True for _ in found)


async def _fail(manager: JobManager, job: Job) -> None:
    await manager.finish_job(job, status=Status.FAILED, delete_job=False)


async def _recover_one(manager: JobManager, job: Job, idempotent: Collection[str]) -> Outcome:
    """Retry, supersede or fail one stalled job. A retry refused as a unique violation means
    the next periodic run was deferred between the check and the retry: superseded."""
    if job.task_name not in idempotent:
        await _fail(manager, job)
        return Outcome.FAILED
    if job.queueing_lock is not None and await _waiting(manager, job.queueing_lock):
        await _fail(manager, job)
        return Outcome.SUPERSEDED
    try:
        await manager.retry_job(job)
    except exceptions.UniqueViolation:
        await _fail(manager, job)
        return Outcome.SUPERSEDED
    return Outcome.RETRIED


async def recover(
    manager: JobManager,
    *,
    max_age_seconds: float = HEARTBEAT_MAX_AGE_SECONDS,
    idempotent: Collection[str] = IDEMPOTENT_TASKS,
) -> list[Recovered]:
    """Retry or fail every job of a worker whose heartbeat is older than
    ``max_age_seconds`` (or that was pruned). One job's failure never stops the others. A
    job retried or finished by a concurrent recovery is no longer doing: skipped."""
    stalled = await manager.get_stalled_jobs(seconds_since_heartbeat=max_age_seconds)
    done: list[Recovered] = []
    for job in stalled:
        if job.id is None:
            continue
        try:
            outcome = await _recover_one(manager, job, idempotent)
        except exceptions.ConnectorException:
            outcome = Outcome.SKIPPED
        RECOVERED.labels(outcome=outcome.value).inc()
        event = log.warning if outcome is Outcome.FAILED else log.info
        event(
            "stalled_jobs.recovered",
            job_id=job.id,
            task=job.task_name,
            outcome=outcome.value,
            attempts=job.attempts,
        )
        done.append(Recovered(job.id, job.task_name, outcome))
    return done
