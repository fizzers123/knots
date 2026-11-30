"""FT-092: the stalled-job recovery (``vibesoar_worker.stalled_jobs``), two ways.

- with procrastinate's in-memory connector: which job is retried, superseded or failed;
- against PostgreSQL with procrastinate's own schema (a scratch database), the reset of
  FT-030 step 2c's slot run: a killed worker leaves ``vibesoar.signals.poll`` ``doing`` with
  its lock, the next poll waits behind it and never runs; after the recovery it runs again.

The database tests skip without a server (``VIBESOAR_REQUIRE_DB=1`` makes them fail).
"""

import inspect
import os
import secrets
from collections.abc import AsyncIterator, Iterator

import procrastinate
import psycopg
import pytest
from procrastinate.jobs import Job, Status
from procrastinate.manager import JobManager
from procrastinate.testing import InMemoryConnector
from procrastinate.worker import Worker
from psycopg import sql
from sqlalchemy.engine import make_url

from vibesoar_db.settings import DbSettings
from vibesoar_worker.app import app as worker_app
from vibesoar_worker.signals.tasks import LOCK as POLL_LOCK
from vibesoar_worker.signals.tasks import POLL_TASK
from vibesoar_worker.signals.tasks import QUEUE as SIGNALS_QUEUE
from vibesoar_worker.stalled_jobs import (
    HEARTBEAT_MAX_AGE_SECONDS,
    IDEMPOTENT_TASKS,
    TASK_NAME,
    Outcome,
    recover,
)
from vibesoar_worker.stalled_jobs.tasks import CRON, LOCK, QUEUE

ACTION = "vibesoar.actions.run"
"""A task that acts on the world: never retried blindly."""


def poll(queueing_lock: str | None = POLL_LOCK) -> Job:
    return Job(
        id=None,
        queue=SIGNALS_QUEUE,
        lock=POLL_LOCK,
        queueing_lock=queueing_lock,
        task_name=POLL_TASK,
        task_kwargs={"timestamp": 0},
    )


def action() -> Job:
    return Job(
        id=None,
        queue="actions",
        lock="action-run-1",
        queueing_lock=None,
        task_name=ACTION,
        task_kwargs={"runId": "run-1"},
    )


def test_the_heartbeat_max_age_is_procrastinates_stalled_worker_timeout() -> None:
    """The worker runs with procrastinate's defaults (``run_worker_async`` without them)."""
    default = inspect.signature(Worker.__init__).parameters["stalled_worker_timeout"].default
    assert default == HEARTBEAT_MAX_AGE_SECONDS


def test_only_the_listed_idempotent_tasks_are_retried() -> None:
    assert {POLL_TASK, TASK_NAME} <= IDEMPOTENT_TASKS
    assert ACTION not in IDEMPOTENT_TASKS
    assert not any(name.startswith("vibesoar.actions.") for name in IDEMPOTENT_TASKS)
    assert not any(name.startswith("vibesoar.playbooks.") for name in IDEMPOTENT_TASKS)


def test_the_recovery_is_registered_as_a_periodic_task() -> None:
    [periodic] = [
        p for p in worker_app.periodic_registry.periodic_tasks.values() if p.task.name == TASK_NAME
    ]
    assert (periodic.cron, periodic.task.queue, periodic.task.lock) == (CRON, QUEUE, LOCK)
    assert periodic.configure_kwargs.get("queueing_lock") == LOCK


@pytest.fixture
async def memory() -> AsyncIterator[tuple[InMemoryConnector, JobManager]]:
    connector = InMemoryConnector()
    app = procrastinate.App(connector=connector)
    async with app.open_async():
        yield connector, app.job_manager


async def doing(manager: JobManager, job: Job, worker_id: int) -> int:
    deferred = await manager.defer_job_async(job)
    fetched = await manager.fetch_job(queues=None, worker_id=worker_id)
    assert fetched is not None
    assert fetched.id == deferred.id
    assert deferred.id is not None
    return deferred.id


async def test_a_live_workers_job_is_left_alone(
    memory: tuple[InMemoryConnector, JobManager],
) -> None:
    connector, manager = memory
    worker = await manager.register_worker()
    job_id = await doing(manager, poll(), worker)
    assert await recover(manager) == []
    assert connector.jobs[job_id]["status"] == "doing"


async def test_a_dead_workers_jobs_are_retried_or_failed(
    memory: tuple[InMemoryConnector, JobManager],
) -> None:
    """The container was killed: no heartbeat since, and the next worker pruned it."""
    connector, manager = memory
    dead = await manager.register_worker()
    poll_id = await doing(manager, poll(queueing_lock=None), dead)
    action_id = await doing(manager, action(), dead)
    await manager.prune_stalled_workers(seconds_since_heartbeat=-1)
    found = {r.job_id: r.outcome for r in await recover(manager)}
    assert found == {poll_id: Outcome.RETRIED, action_id: Outcome.FAILED}
    assert (connector.jobs[poll_id]["status"], connector.jobs[poll_id]["attempts"]) == ("todo", 1)
    assert connector.jobs[action_id]["status"] == "failed"
    assert await recover(manager) == [], "nothing is stalled any more"


async def test_a_waiting_next_run_supersedes_the_stalled_one(
    memory: tuple[InMemoryConnector, JobManager],
) -> None:
    """The waiting job is the next periodic run, stuck behind the stalled one."""
    connector, manager = memory
    dead = await manager.register_worker()
    stalled = await doing(manager, poll(), dead)
    waiting = await manager.defer_job_async(poll())
    await manager.prune_stalled_workers(seconds_since_heartbeat=-1)
    [recovered] = await recover(manager)
    assert (recovered.job_id, recovered.outcome) == (stalled, Outcome.SUPERSEDED)
    assert connector.jobs[stalled]["status"] == "failed"
    live = await manager.register_worker()
    fetched = await manager.fetch_job(queues=None, worker_id=live)
    assert fetched is not None
    assert fetched.id == waiting.id


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="module")
def conninfo() -> Iterator[str]:
    """A scratch database with procrastinate's schema only, dropped afterwards."""
    server = _server_url()
    name = f"vibesoar_test_ft092_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name, drivername="postgresql")
    try:
        yield url.render_as_string(hide_password=False)
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def queue(conninfo: str) -> AsyncIterator[tuple[JobManager, str]]:
    app = procrastinate.App(connector=procrastinate.PsycopgConnector(conninfo=conninfo))
    async with app.open_async():
        await app.schema_manager.apply_schema_async()
        yield app.job_manager, conninfo
    with psycopg.connect(conninfo, autocommit=True) as connection:
        connection.execute("DROP SCHEMA public CASCADE")
        connection.execute("CREATE SCHEMA public")


def kill(conninfo: str, worker_id: int) -> None:
    """The container is gone: its last heartbeat is older than the maximum age."""
    with psycopg.connect(conninfo, autocommit=True) as connection:
        connection.execute(
            "UPDATE procrastinate_workers SET last_heartbeat = now() - interval '1 minute' "
            "WHERE id = %s",
            (worker_id,),
        )


async def status(manager: JobManager, job_id: int) -> Status:
    return await manager.get_job_status_async(job_id)


async def test_after_a_recreated_worker_the_signal_poll_runs_again(
    queue: tuple[JobManager, str],
) -> None:
    """The next periodic poll is deferred while the first one runs; then the worker dies."""
    manager, conninfo = queue
    dead = await manager.register_worker()
    stalled = await manager.defer_job_async(poll())
    assert stalled.id is not None
    fetched = await manager.fetch_job(queues=[SIGNALS_QUEUE], worker_id=dead)
    assert fetched is not None
    assert fetched.id == stalled.id
    waiting = await manager.defer_job_async(poll())
    kill(conninfo, dead)
    live = await manager.register_worker()
    assert await manager.fetch_job(queues=[SIGNALS_QUEUE], worker_id=live) is None, (
        "the stalled poll holds its lock: intake has stopped"
    )

    [recovered] = await recover(manager)
    assert (recovered.job_id, recovered.outcome) == (stalled.id, Outcome.SUPERSEDED)
    assert await status(manager, stalled.id) is Status.FAILED
    resumed = await manager.fetch_job(queues=[SIGNALS_QUEUE], worker_id=live)
    assert resumed is not None, "intake runs again"
    assert resumed.id == waiting.id
    assert await recover(manager) == [], "a live worker's poll is never touched"


async def test_a_stalled_poll_without_a_waiting_one_is_retried(
    queue: tuple[JobManager, str],
) -> None:
    manager, conninfo = queue
    dead = await manager.register_worker()
    stalled = await manager.defer_job_async(poll())
    assert stalled.id is not None
    assert await manager.fetch_job(queues=[SIGNALS_QUEUE], worker_id=dead) is not None
    kill(conninfo, dead)
    [recovered] = await recover(manager)
    assert recovered.outcome is Outcome.RETRIED
    assert await status(manager, stalled.id) is Status.TODO
    live = await manager.register_worker()
    again = await manager.fetch_job(queues=[SIGNALS_QUEUE], worker_id=live)
    assert again is not None
    assert (again.id, again.attempts) == (stalled.id, 1)


async def test_a_stalled_action_is_failed_and_frees_its_lock(
    queue: tuple[JobManager, str],
) -> None:
    manager, conninfo = queue
    dead = await manager.register_worker()
    stalled = await manager.defer_job_async(action())
    assert stalled.id is not None
    assert await manager.fetch_job(queues=["actions"], worker_id=dead) is not None
    kill(conninfo, dead)
    [recovered] = await recover(manager)
    assert recovered.outcome is Outcome.FAILED
    assert await status(manager, stalled.id) is Status.FAILED
    retried = await manager.list_jobs_async(id=stalled.id)
    assert [j.attempts for j in retried] == [1], "failed once, not rerun"


async def test_a_heartbeat_younger_than_the_maximum_age_is_alive(
    queue: tuple[JobManager, str],
) -> None:
    manager, _ = queue
    worker = await manager.register_worker()
    stalled = await manager.defer_job_async(poll())
    assert await manager.fetch_job(queues=[SIGNALS_QUEUE], worker_id=worker) is not None
    assert await recover(manager) == []
    assert stalled.id is not None
    assert await status(manager, stalled.id) is Status.DOING
