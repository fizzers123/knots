"""The one paved road for a deferral with a queueing lock (AN-088).

Procrastinate's unique index ``procrastinate_jobs_queueing_lock_idx_v1`` (``queueing_lock``
``WHERE status = 'todo'``) refuses a second waiting job with the same lock, and PostgreSQL
writes an ``ERROR`` line for every refusal before procrastinate turns it into
``AlreadyEnqueued``. A poller whose next run waits behind a running one did that on every tick
(knots-test, 2026-11-25), which hides real errors from an operator or a SIEM rule.

Every lock-holding deferral of the worker therefore asks first, in the same statement as the
insert, whether a job with that lock waits. If so, nothing is inserted and the caller gets
``AlreadyEnqueued`` exactly as before (``QuietJobManager``), or ``None`` (``defer_in_session``).

**The race.** Two deferrers that both find no waiting job both insert; the unique index stays
the final guard, refuses one, and that one raises as it always did. There is still exactly one
waiting job per lock; a lost race may log one error, never one per tick.

**One statement (AN-089).** The job statement is ``vibesoar_db.queueing``'s, which the API's
deferrals run too: :data:`DEFER_IN_SESSION` is its SQLAlchemy text and
:data:`DEFER_JOB_UNLESS_QUEUED` its rendering for procrastinate's psycopg connector; the
periodic statement asks the same check (``WAITING_CHECK``, pinned). The worker's in-session
deferrals (the CTI triggers) bind ``BACKGROUND_PRIORITY``, as before.

**Procrastinate 3.10.0** is taken as it is. ``tests/queueing/test_procrastinate_pin.py`` pins
the methods overridden here, the queries they replace, the SQL functions and the index.
"""

from collections.abc import Mapping
from typing import Final

import procrastinate
from procrastinate import exceptions
from procrastinate.jobs import Job, Status
from procrastinate.manager import JobManager
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import JsonValue
from vibesoar_db import queueing as shared

WAITING_STATUS: Final = Status.TODO.value
"""The status the unique index covers: the check asks exactly what the index refuses."""

WAITING_CHECK: Final = shared.WAITING_CHECK
"""The index's key and predicate, which every statement below asks before it inserts."""

DEFER_PERIODIC_UNLESS_QUEUED: Final = (
    "WITH waiting AS MATERIALIZED (SELECT EXISTS (SELECT 1 FROM procrastinate_jobs "
    "WHERE queueing_lock = %(queueing_lock)s AND status = 'todo') AS queued) "
    "SELECT queued, CASE WHEN queued THEN NULL ELSE "
    "procrastinate_defer_periodic_job_v2(%(queue)s, %(lock)s, %(queueing_lock)s, "
    "%(task_name)s, %(priority)s, %(periodic_id)s, %(defer_timestamp)s, %(args)s) "
    "END AS id FROM waiting"
)
"""procrastinate's ``defer_periodic_job`` query, run only when no job with the lock waits."""

DEFER_JOB_UNLESS_QUEUED: Final = shared.psycopg_form()
"""The shared statement (``vibesoar_db.queueing``) for procrastinate's psycopg connector."""

DEFER_IN_SESSION: Final = shared.DEFER_UNLESS_QUEUED
"""The shared statement for a SQLAlchemy session: the API's deferrals run the same text."""


def already_enqueued(queueing_lock: str) -> exceptions.AlreadyEnqueued:
    """The refusal procrastinate raises for a waiting job, with its message word for word."""
    return exceptions.AlreadyEnqueued(
        "Job cannot be enqueued: there is already a job in the queue "
        f"with the queueing lock {queueing_lock}"
    )


class QuietJobManager(JobManager):
    """procrastinate's ``JobManager``, but a deferral whose queueing lock already has a waiting
    job is refused before the insert, so PostgreSQL logs no unique violation.

    Only ``PsycopgConnector`` takes the quiet path. A batch of several jobs, a job without a
    queueing lock and any other connector (the in-memory one of procrastinate's tests) run
    procrastinate's own code unchanged.
    """

    def _quiet(self) -> procrastinate.PsycopgConnector | None:
        connector = self.connector
        return connector if isinstance(connector, procrastinate.PsycopgConnector) else None

    async def defer_periodic_job(
        self,
        job: Job,
        periodic_id: str,
        defer_timestamp: int,
    ) -> int | None:
        connector = self._quiet()
        if connector is None or job.queueing_lock is None:
            return await super().defer_periodic_job(job, periodic_id, defer_timestamp)
        # EXTERNAL(procrastinate 3.10.0): its defer_periodic_job checks the timestamp first
        if job.task_kwargs.get("timestamp") != defer_timestamp:
            raise exceptions.InvalidTimestamp
        try:
            result = await connector.execute_query_one_async(
                query=DEFER_PERIODIC_UNLESS_QUEUED,
                task_name=job.task_name,
                defer_timestamp=defer_timestamp,
                periodic_id=periodic_id,
                queue=job.queue,
                priority=job.priority,
                lock=job.lock,
                queueing_lock=job.queueing_lock,
                args=job.task_kwargs,
            )
        except exceptions.UniqueViolation as exc:
            # EXTERNAL(procrastinate 3.10.0): maps the index's violation to AlreadyEnqueued
            self._raise_already_enqueued(exc=exc, queueing_lock=job.queueing_lock)
        if result["queued"] is True:
            raise already_enqueued(job.queueing_lock)
        job_id = result["id"]
        return job_id if isinstance(job_id, int) else None

    async def batch_defer_jobs_async(
        self,
        jobs: list[Job],
        connection: object | None = None,
    ) -> list[Job]:
        connector = self._quiet()
        queueing_lock = jobs[0].queueing_lock if len(jobs) == 1 else None
        if connector is None or queueing_lock is None:
            return await super().batch_defer_jobs_async(jobs=jobs, connection=connection)
        [job] = jobs
        arguments: dict[str, object] = {
            "queue": job.queue,
            "task_name": job.task_name,
            "priority": job.priority,
            "lock": job.lock,
            "queueing_lock": queueing_lock,
            "args": job.task_kwargs,
            "scheduled_at": job.scheduled_at,
        }
        try:
            if connection is None:
                result = await connector.execute_query_one_async(
                    DEFER_JOB_UNLESS_QUEUED, **arguments
                )
            else:
                result = await connector.execute_query_one_async_with_connection(
                    connection, DEFER_JOB_UNLESS_QUEUED, **arguments
                )
        except exceptions.UniqueViolation as exc:
            # EXTERNAL(procrastinate 3.10.0): maps the index's violation to AlreadyEnqueued
            self._raise_already_enqueued(exc=exc, queueing_lock=queueing_lock)
        if result["queued"] is True:
            raise already_enqueued(queueing_lock)
        return [job.evolve(id=result["id"], status=WAITING_STATUS)]


async def defer_in_session(
    session: AsyncSession,
    *,
    queue: str,
    task_name: str,
    lock: str | None,
    queueing_lock: str,
    args: Mapping[str, JsonValue],
) -> int | None:
    """Queue one job in the caller's transaction: its id, or ``None`` when a job with
    ``queueing_lock`` already waits. A lost race raises ``IntegrityError`` from the index, so
    the caller keeps its savepoint around the call."""
    result = await session.execute(
        shared.DEFER_UNLESS_QUEUED_STATEMENT,
        shared.parameters(
            queue=queue,
            task_name=task_name,
            priority=shared.BACKGROUND_PRIORITY,
            queueing_lock=queueing_lock,
            args=args,
            lock=lock,
        ),
    )
    job_id = result.one().id
    return job_id if isinstance(job_id, int) else None
