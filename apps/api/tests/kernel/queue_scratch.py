"""AN-101: a scratch database with the procrastinate schema the bank runs (migration 0003's
vendored file), the worker's app on it, a backlog of every periodic task, and the two ways an
action run is deferred: the API's (in a request's SQLAlchemy transaction) and the worker's."""

import importlib
import os
import secrets
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Final

import procrastinate
import psycopg
import pytest
from procrastinate.periodic import PeriodicDeferrer
from psycopg import sql
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

import vibesoar_db
import vibesoar_worker
from vibesoar_api.kernel.queue import defer_with_procrastinate
from vibesoar_contracts.decisions import DECISION_POINTS
from vibesoar_db.settings import DbSettings
from vibesoar_worker.actions.tasks import defer_execution
from vibesoar_worker.app import app as worker_app
from vibesoar_worker.discovery import discover_task_modules
from vibesoar_worker.flows.decision_tasks import defer_point

SCHEMA: Final = (
    Path(vibesoar_db.__file__).parent / "migrations" / "sql" / "procrastinate-3.10.0.sql"
)
BACKLOG_TIMESTAMP: Final = 1_790_000_000
"""One schedule slot for every periodic task of the backlog."""
for task_module in discover_task_modules(vibesoar_worker):
    importlib.import_module(task_module)
SCHEDULES: Final = worker_app.periodic_registry
SCHEDULED: Final = dict(SCHEDULES.periodic_tasks)
"""The worker's schedules, every task module imported first (as a worker's start does), read
before a test sets them aside."""

Deferral = Callable[[str, uuid.UUID], Awaitable[None]]


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@contextmanager
def scratch_queue_database(prefix: str) -> Iterator[str]:
    """A database with only procrastinate's schema, dropped afterwards; skips without a
    server unless ``VIBESOAR_REQUIRE_DB=1``."""
    server = _server_url()
    name = f"vibesoar_test_{prefix}_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    rendered = (
        make_url(server)
        .set(database=name, drivername="postgresql")
        .render_as_string(hide_password=False)
    )
    try:
        with psycopg.connect(rendered, autocommit=True) as connection:
            connection.execute(SCHEMA.read_bytes())
        yield rendered
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def empty_queue(conninfo: str) -> None:
    with psycopg.connect(conninfo, autocommit=True) as connection:
        connection.execute(
            "TRUNCATE procrastinate_periodic_defers, procrastinate_events, procrastinate_jobs, "
            "procrastinate_workers RESTART IDENTITY CASCADE"
        )


@asynccontextmanager
async def worker_on(conninfo: str) -> AsyncIterator[procrastinate.App]:
    """The worker's own app (its tasks, its quiet job manager) on the scratch database, with
    its schedules set aside: a running loop defers nothing of its own while a test runs."""
    connector = procrastinate.PsycopgConnector(conninfo=conninfo)
    with worker_app.replace_connector(connector):
        async with worker_app.open_async():
            SCHEDULES.periodic_tasks = {}
            try:
                yield worker_app
            finally:
                SCHEDULES.periodic_tasks = dict(SCHEDULED)


async def queue_periodic_backlog(app: procrastinate.App) -> list[str]:
    """One waiting job of every periodic task of the worker, as its deferrer queues them, and
    of every decision point (the decision notebooks the canaries and the pollers queue);
    returns their task names in queue order."""
    due = [(periodic, BACKLOG_TIMESTAMP) for periodic in SCHEDULED.values()]
    await PeriodicDeferrer(registry=SCHEDULES).defer_jobs(due)
    for point in DECISION_POINTS:
        await defer_point(point)
    rows = await app.connector.execute_query_all_async(
        "SELECT task_name FROM procrastinate_jobs WHERE status = 'todo' ORDER BY id"
    )
    return [str(row["task_name"]) for row in rows]


async def defer_like_the_api(conninfo: str, run_id: uuid.UUID) -> None:
    """``createActionRun``'s deferral: in the request's transaction, committed with it."""
    engine = create_async_engine(
        make_url(conninfo)
        .set(drivername="postgresql+psycopg")
        .render_as_string(hide_password=False)
    )
    try:
        async with async_sessionmaker(engine)() as session, session.begin():
            await defer_with_procrastinate(session, run_id)
    finally:
        await engine.dispose()


async def defer_like_the_worker(conninfo: str, run_id: uuid.UUID) -> None:
    """A playbook's, an automation's or an approval's deferral inside the worker."""
    del conninfo
    await defer_execution(run_id)


DEFERRALS: Final[dict[str, Deferral]] = {
    "api": defer_like_the_api,
    "worker": defer_like_the_worker,
}
