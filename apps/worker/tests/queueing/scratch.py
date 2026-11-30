"""AN-088: the helpers on the scratch database: the worker's app on one backend, the server's
own count of failed transactions with its marker, and the queue's waiting jobs."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Final

import procrastinate
import psycopg
from procrastinate.exceptions import AlreadyEnqueued
from procrastinate.jobs import Job
from procrastinate.manager import JobManager

from vibesoar_worker.app import app as worker_app

MARKER_LOCK: Final = "an088-marker"
FLUSH_WAIT_SECONDS: Final = 30.0


@asynccontextmanager
async def one_backend(conninfo: str) -> AsyncIterator[procrastinate.App]:
    connector = procrastinate.PsycopgConnector(conninfo=conninfo, min_size=1, max_size=1)
    with worker_app.replace_connector(connector):
        async with worker_app.open_async():
            yield worker_app


def rollbacks(conninfo: str) -> int:
    with psycopg.connect(conninfo, autocommit=True) as connection:
        connection.execute("SELECT pg_stat_clear_snapshot()")
        row = connection.execute(
            "SELECT xact_rollback FROM pg_stat_database WHERE datname = current_database()"
        ).fetchone()
    assert row is not None
    count = row[0]
    assert isinstance(count, int)
    return count


async def published_rollbacks(conninfo: str, at_least: int) -> int:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + FLUSH_WAIT_SECONDS
    count = rollbacks(conninfo)
    while count < at_least and loop.time() < deadline:
        await asyncio.sleep(0.2)
        count = rollbacks(conninfo)
    return count


def waiting_jobs(conninfo: str, queueing_lock: str) -> list[int]:
    with psycopg.connect(conninfo, autocommit=True) as connection:
        rows = connection.execute(
            "SELECT id FROM procrastinate_jobs WHERE queueing_lock = %s AND status = 'todo'",
            (queueing_lock,),
        ).fetchall()
    return [int(row[0]) for row in rows]


def set_status(conninfo: str, job_id: int, status: str) -> None:
    with psycopg.connect(conninfo, autocommit=True) as connection:
        connection.execute(
            "UPDATE procrastinate_jobs SET status = %s::procrastinate_job_status WHERE id = %s",
            (status, job_id),
        )


async def refused_once_by_the_index(app: procrastinate.App) -> None:
    manager = JobManager(app.connector)
    job = Job(
        id=None, queue="an088", lock=None, queueing_lock=MARKER_LOCK, task_name="an088.marker"
    )
    await manager.defer_job_async(job)
    try:
        await manager.defer_job_async(job)
    except AlreadyEnqueued:
        return
    raise AssertionError("the marker was not refused by the queueing lock index")


async def unique_violations_of(conninfo: str, app: procrastinate.App, before: int) -> int:
    await refused_once_by_the_index(app)
    await app.connector.execute_query_one_async("SELECT pg_stat_force_next_flush() AS flushed")
    return await published_rollbacks(conninfo, before + 1) - before - 1
