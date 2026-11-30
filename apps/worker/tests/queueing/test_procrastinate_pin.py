"""AN-088: what ``vibesoar_worker.queueing`` takes from procrastinate, pinned. An upgrade that
changes any of it fails here, so the quiet deferral is reviewed again and never stops
deduplicating silently."""

import importlib.metadata
import inspect
from typing import Final

import psycopg
from procrastinate import manager, sql
from procrastinate.jobs import Status
from procrastinate.manager import JobManager

from vibesoar_worker import queueing
from vibesoar_worker.queueing import QuietJobManager

PINNED: Final = "3.10.0"
INDEX: Final = "procrastinate_jobs_queueing_lock_idx_v1"
SIGNATURES: Final = {
    "defer_periodic_job": (
        "(self, job: 'jobs_module.Job', periodic_id: 'str', defer_timestamp: 'int') -> 'int | None'"
    ),
    "batch_defer_jobs_async": (
        "(self, jobs: 'list[jobs_module.Job]', connection: 'Any | None' = None) "
        "-> 'list[jobs_module.Job]'"
    ),
}
PROCRASTINATE_QUERIES: Final = {
    "defer_periodic_job": (
        "SELECT procrastinate_defer_periodic_job_v2(%(queue)s, %(lock)s, %(queueing_lock)s, "
        "%(task_name)s, %(priority)s, %(periodic_id)s, %(defer_timestamp)s, %(args)s) AS id;"
    ),
    "defer_jobs": (
        "SELECT  unnest(\n  procrastinate_defer_jobs_v1(\n"
        "    %(jobs)s::procrastinate_job_to_defer_v1[]\n  )\n) AS id;"
    ),
}
FUNCTIONS: Final = (
    "procrastinate_defer_periodic_job_v2(character varying, character varying, "
    "character varying, character varying, integer, character varying, bigint, jsonb)",
    "procrastinate_defer_jobs_v1(procrastinate_job_to_defer_v1[])",
)
JOB_TO_DEFER: Final = [
    ("queue_name", "character varying"),
    ("task_name", "character varying"),
    ("priority", "integer"),
    ("lock", "text"),
    ("queueing_lock", "text"),
    ("args", "jsonb"),
    ("scheduled_at", "timestamp with time zone"),
]


def _parameters(method: object) -> list[tuple[str, object, object]]:
    assert callable(method)
    return [(p.name, p.kind, p.default) for p in inspect.signature(method).parameters.values()]


def test_procrastinate_is_the_pinned_version() -> None:
    assert importlib.metadata.version("procrastinate") == PINNED


def test_the_overridden_methods_keep_procrastinates_signatures() -> None:
    for name, signature in SIGNATURES.items():
        base = getattr(JobManager, name)
        assert str(inspect.signature(base)) == signature
        assert _parameters(getattr(QuietJobManager, name)) == _parameters(base)


def test_procrastinates_queries_and_refusal_are_the_ones_wrapped() -> None:
    for name, query in PROCRASTINATE_QUERIES.items():
        assert sql.queries[name] == query
    assert manager.QUEUEING_LOCK_CONSTRAINT == INDEX


def test_every_statement_asks_exactly_what_the_index_refuses() -> None:
    assert queueing.WAITING_STATUS == Status.TODO.value == "todo"
    psycopg_check = queueing.WAITING_CHECK.format("%(queueing_lock)s")
    assert psycopg_check in queueing.DEFER_PERIODIC_UNLESS_QUEUED
    assert psycopg_check in queueing.DEFER_JOB_UNLESS_QUEUED
    assert queueing.WAITING_CHECK.format(":queueing_lock") in queueing.DEFER_IN_SESSION
    assert "procrastinate_defer_periodic_job_v2(" in queueing.DEFER_PERIODIC_UNLESS_QUEUED
    assert "procrastinate_defer_jobs_v1(" in queueing.DEFER_JOB_UNLESS_QUEUED
    assert "procrastinate_defer_jobs_v1(" in queueing.DEFER_IN_SESSION


def test_the_index_is_unique_on_the_queueing_lock_while_todo(database: str) -> None:
    with psycopg.connect(database, autocommit=True) as connection:
        row = connection.execute(
            "SELECT i.indisunique, pg_get_expr(i.indpred, i.indrelid), "
            "array_agg(a.attname::text ORDER BY a.attnum) "
            "FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid "
            "JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey) "
            "WHERE c.relname = %s GROUP BY i.indisunique, i.indpred, i.indrelid",
            (INDEX,),
        ).fetchone()
    assert row == (True, "(status = 'todo'::procrastinate_job_status)", ["queueing_lock"])


def test_the_called_functions_exist_in_the_schema(database: str) -> None:
    with psycopg.connect(database, autocommit=True) as connection:
        for function in FUNCTIONS:
            found = connection.execute("SELECT to_regprocedure(%s)", (function,)).fetchone()
            assert found is not None
            assert found[0] is not None, function
        columns = connection.execute(
            "SELECT a.attname::text, format_type(a.atttypid, a.atttypmod) FROM pg_attribute a "
            "JOIN pg_type t ON t.typrelid = a.attrelid "
            "WHERE t.typname = 'procrastinate_job_to_defer_v1' AND a.attnum > 0 "
            "ORDER BY a.attnum"
        ).fetchall()
    assert columns == JOB_TO_DEFER
