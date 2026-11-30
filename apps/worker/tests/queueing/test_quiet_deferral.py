"""AN-088: a tick whose queueing lock already has a waiting job defers nothing and is never
refused by the unique index, so PostgreSQL logs no ``ERROR`` line for it.

The meter is the server's own ``pg_stat_database.xact_rollback`` of the scratch database: an
insert the index refuses fails its statement, the one PostgreSQL logs, and the server counts it
whoever sent it (here procrastinate's own pool). It needs no hook in the code under test, unlike
catching ``UniqueViolation`` in the driver. Each measurement ends with a marker refusal on the
same backend and a forced statistics flush, so the test asserts the exact difference; the
control (procrastinate's plain manager) is counted on every tick.
"""

import asyncio
from typing import Final

import procrastinate
import psycopg
import pytest
from procrastinate.exceptions import AlreadyEnqueued
from procrastinate.manager import JobManager
from procrastinate.testing import InMemoryConnector

from vibesoar_worker.detection.tasks import LOCK, poll_detection
from vibesoar_worker.queueing import QuietJobManager

from .scratch import one_backend, rollbacks, set_status, unique_violations_of, waiting_jobs

PERIODIC_ID: Final = "detection-poll"
ROUNDS: Final = 20
WAIT_SECONDS: Final = 10.0


async def tick(job_manager: JobManager, timestamp: int) -> int | None:
    job = poll_detection.configure(queueing_lock=LOCK, task_kwargs={"timestamp": timestamp}).job
    return await job_manager.defer_periodic_job(job, PERIODIC_ID, timestamp)


def periodic_defers(conninfo: str) -> list[int]:
    with psycopg.connect(conninfo, autocommit=True) as connection:
        rows = connection.execute(
            "SELECT defer_timestamp FROM procrastinate_periodic_defers ORDER BY defer_timestamp"
        ).fetchall()
    return [int(row[0]) for row in rows]


async def blocked_on_a_lock(conninfo: str) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + WAIT_SECONDS
    while loop.time() < deadline:
        with psycopg.connect(conninfo, autocommit=True) as connection:
            row = connection.execute(
                "SELECT count(*) FROM pg_stat_activity "
                "WHERE datname = current_database() AND wait_event_type = 'Lock'"
            ).fetchone()
        if row is not None and int(row[0]) > 0:
            return
        await asyncio.sleep(0.05)
    raise AssertionError("the tick never waited on the uncommitted job")


async def test_a_tick_with_a_waiting_job_defers_nothing_and_is_not_refused(database: str) -> None:
    async with one_backend(database) as app:
        assert isinstance(app.job_manager, QuietJobManager)
        first = await tick(app.job_manager, 1)
        before = rollbacks(database)
        for timestamp in range(2, 7):
            with pytest.raises(AlreadyEnqueued):
                await tick(app.job_manager, timestamp)
        assert await unique_violations_of(database, app, before) == 0
    assert waiting_jobs(database, LOCK) == [first]
    assert periodic_defers(database) == [1]


async def test_procrastinates_own_manager_is_refused_on_every_tick(database: str) -> None:
    async with one_backend(database) as app:
        plain = JobManager(app.connector)
        await tick(plain, 1)
        before = rollbacks(database)
        for timestamp in range(2, 5):
            with pytest.raises(AlreadyEnqueued):
                await tick(plain, timestamp)
        assert await unique_violations_of(database, app, before) == 3


async def test_a_running_job_does_not_hold_back_the_next_tick(database: str) -> None:
    async with one_backend(database) as app:
        running = await tick(app.job_manager, 1)
        assert running is not None
        set_status(database, running, "doing")
        waiting = await tick(app.job_manager, 2)
    assert waiting is not None
    assert waiting_jobs(database, LOCK) == [waiting]


async def test_when_the_waiting_job_finishes_the_next_tick_defers_again(database: str) -> None:
    async with one_backend(database) as app:
        first = await tick(app.job_manager, 1)
        assert first is not None
        with pytest.raises(AlreadyEnqueued):
            await tick(app.job_manager, 2)
        set_status(database, first, "doing")
        set_status(database, first, "succeeded")
        second = await tick(app.job_manager, 3)
    assert second is not None
    assert second != first
    assert waiting_jobs(database, LOCK) == [second]


async def test_two_concurrent_ticks_still_give_one_waiting_job(database: str) -> None:
    connectors = [procrastinate.PsycopgConnector(conninfo=database) for _ in range(2)]
    managers = [QuietJobManager(connector) for connector in connectors]
    for connector in connectors:
        await connector.open_async()
    try:
        for round_number in range(ROUNDS):
            outcomes = await asyncio.gather(
                tick(managers[0], 2 * round_number + 1),
                tick(managers[1], 2 * round_number + 2),
                return_exceptions=True,
            )
            deferred = [outcome for outcome in outcomes if isinstance(outcome, int)]
            refused = [outcome for outcome in outcomes if isinstance(outcome, AlreadyEnqueued)]
            assert (len(deferred), len(refused)) == (1, 1), outcomes
            assert waiting_jobs(database, LOCK) == deferred
            set_status(database, deferred[0], "doing")
            set_status(database, deferred[0], "succeeded")
    finally:
        for connector in connectors:
            await connector.close_async()


async def test_a_lost_race_is_refused_by_the_index_once(database: str) -> None:
    async with one_backend(database) as app:
        before = rollbacks(database)
        with psycopg.connect(database) as holder:
            row = holder.execute(
                "SELECT (procrastinate_defer_jobs_v1(ARRAY[ROW('detection', %s, 0, %s, %s, "
                "'{}'::jsonb, NULL)::procrastinate_job_to_defer_v1]))[1]",
                (poll_detection.name, LOCK, LOCK),
            ).fetchone()
            assert row is not None
            racing = asyncio.create_task(tick(app.job_manager, 1))
            await blocked_on_a_lock(database)
            holder.commit()
            with pytest.raises(AlreadyEnqueued):
                await racing
        assert await unique_violations_of(database, app, before) == 1
    assert waiting_jobs(database, LOCK) == [int(row[0])]


async def test_another_connector_keeps_procrastinates_own_path() -> None:
    connector = InMemoryConnector()
    job_manager = QuietJobManager(connector)
    assert await tick(job_manager, 1) is not None
    with pytest.raises(AlreadyEnqueued):
        await tick(job_manager, 2)
    assert [name for name, _ in connector.queries] == ["defer_periodic_job", "defer_periodic_job"]
