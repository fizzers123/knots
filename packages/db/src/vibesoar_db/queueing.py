"""The one deferral statement of KNOTS that asks the queueing lock first (AN-088, AN-089).

Procrastinate's unique index ``procrastinate_jobs_queueing_lock_idx_v1`` (``queueing_lock``
``WHERE status = 'todo'``) refuses a second waiting job with the same lock, and PostgreSQL
writes an ``ERROR`` line for every refusal, inside a savepoint too. A deferral that runs while
a job with its lock waits (a firewall change edited twice, a burst of identity requests, a
poller's tick behind a running job) did that each time, which hides real errors from an
operator or a SIEM rule that reads the database log.

:data:`DEFER_UNLESS_QUEUED` therefore asks first, in the same statement as the insert, whether
a job with that lock waits. If so, it inserts nothing and returns ``queued`` true and no id.
It lives here, beside procrastinate's vendored schema (migration 0003), because both the API
and the worker import this package and the API never imports the worker (VL-5). The API's
deferrals call :func:`defer_unless_queued`; ``vibesoar_worker.queueing`` renders the same text
for procrastinate's psycopg connector with :func:`psycopg_form`, so there is one
copy, and its pin test (``apps/worker/tests/queueing/test_procrastinate_pin.py``) covers it.

**The priority is bound by every caller** (AN-101): :func:`defer_unless_queued` has no default,
so an action run keeps ``ACTION_RUN_PRIORITY``, a job a person waits for keeps
``PERSON_WAITS_PRIORITY`` (both ``vibesoar_api.kernel.queue``) and work nobody waits for names
:data:`BACKGROUND_PRIORITY`.

**The race.** Two deferrers that both find no waiting job both insert; the unique index stays
the final guard and refuses one. :func:`defer_unless_queued` keeps the savepoint and its
``IntegrityError`` catch for that, so the caller's transaction goes on. There is still exactly
one waiting job per lock; a lost race may log one error, never one per deferral.

**No NULL lock.** ``queueing_lock = NULL`` is never true, so a job without a lock would always
be inserted. The functions here take a ``str`` lock only, and every caller passes one; a job
without a lock goes through procrastinate's own path (``vibesoar_worker.queueing``).
"""

import json
from collections.abc import Mapping
from typing import Final

from sqlalchemy import TextClause, text
from sqlalchemy.engine.default import DefaultDialect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import JsonValue

BACKGROUND_PRIORITY: Final = 0
"""Procrastinate's default: work that no person waits for (periodic jobs, the intake)."""

WAITING_CHECK: Final = "WHERE queueing_lock = {} AND status = 'todo'"
"""The index's key and predicate, which every deferral asks before it inserts."""

DEFER_UNLESS_QUEUED: Final = (
    "WITH waiting AS MATERIALIZED (SELECT EXISTS (SELECT 1 FROM procrastinate_jobs "
    "WHERE queueing_lock = :queueing_lock AND status = 'todo') AS queued) "
    "SELECT queued, CASE WHEN queued THEN NULL ELSE "
    "(procrastinate_defer_jobs_v1(ARRAY[ROW(CAST(:queue AS varchar), "
    "CAST(:task_name AS varchar), CAST(:priority AS integer), CAST(:lock AS text), "
    "CAST(:queueing_lock AS text), CAST(:args AS jsonb), CAST(:scheduled_at AS timestamptz))"
    "::procrastinate_job_to_defer_v1]))[1] END AS id FROM waiting"
)
"""procrastinate's ``defer_jobs`` for one job, run only when no job with the lock waits, in
SQLAlchemy's parameter style."""

DEFER_UNLESS_QUEUED_STATEMENT: Final[TextClause] = text(DEFER_UNLESS_QUEUED)

PSYCOPG_PARAMETERS: Final = DefaultDialect(paramstyle="pyformat")
"""psycopg's parameter style (``%(name)s``); the text has no dialect-specific part."""


def psycopg_form() -> str:
    """The same statement in psycopg's parameter style (``%(name)s``), as SQLAlchemy's
    compiler writes it, for procrastinate's own connector (``vibesoar_worker.queueing``)."""
    return str(DEFER_UNLESS_QUEUED_STATEMENT.compile(dialect=PSYCOPG_PARAMETERS))


def parameters(
    *,
    queue: str,
    task_name: str,
    priority: int,
    queueing_lock: str,
    args: Mapping[str, JsonValue],
    lock: str | None = None,
) -> dict[str, object]:
    """The statement's parameters for a job that starts as soon as a worker is free."""
    return {
        "queue": queue,
        "task_name": task_name,
        "priority": priority,
        "lock": lock,
        "queueing_lock": queueing_lock,
        "args": json.dumps(dict(args)),
        "scheduled_at": None,
    }


async def defer_unless_queued(
    session: AsyncSession,
    *,
    queue: str,
    task_name: str,
    priority: int,
    queueing_lock: str,
    args: Mapping[str, JsonValue],
    lock: str | None = None,
) -> None:
    """Queue one job in the caller's transaction unless a job with ``queueing_lock`` already
    waits, which is enough for every caller. A lost race is refused by the index inside the
    savepoint, so the caller's transaction goes on and still exactly one job waits."""
    try:
        async with session.begin_nested():
            await session.execute(
                DEFER_UNLESS_QUEUED_STATEMENT,
                parameters(
                    queue=queue,
                    task_name=task_name,
                    priority=priority,
                    queueing_lock=queueing_lock,
                    args=args,
                    lock=lock,
                ),
            )
    except IntegrityError:
        return
