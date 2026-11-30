"""AN-088: each kind of caller sees what it saw before, without a refusal from the index and
without a new error or warning log: procrastinate's periodic deferrer, an on-demand
``.defer_async`` and the CTI triggers inside a SQLAlchemy transaction. Inside the triggers'
savepoint a refusal is no rolled back transaction, so the driver's ``handle_error`` is the
meter there."""

import asyncio
import logging
from collections.abc import AsyncIterator, Callable, Coroutine, Iterable, Mapping
from types import ModuleType
from typing import Final

import psycopg
import pytest
from procrastinate.exceptions import AlreadyEnqueued
from procrastinate.periodic import PeriodicDeferrer
from sqlalchemy import event
from sqlalchemy.engine import ExceptionContext, make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import CTI_CONNECTOR
from vibesoar_worker.cti_advisories import trigger as advisories
from vibesoar_worker.cti_indicators import trigger as indicators
from vibesoar_worker.detection.tasks import LOCK as POLL_LOCK
from vibesoar_worker.detection.tasks import TASK_NAME as POLL_TASK
from vibesoar_worker.queueing import already_enqueued
from vibesoar_worker.ueba import tasks as ueba

from .scratch import one_backend, rollbacks, unique_violations_of, waiting_jobs
from .test_quiet_deferral import blocked_on_a_lock

INSTANCE: Final = "opencti"
SKIPPED: Final = "skip_periodic_task_queueing_lock"
Trigger = Callable[
    [AsyncSession, str, Iterable[tuple[str, Mapping[str, JsonValue]]]],
    Coroutine[None, None, list[str]],
]


def loud(records: list[logging.LogRecord]) -> list[str]:
    return [record.getMessage() for record in records if record.levelno >= logging.WARNING]


async def test_the_periodic_deferrer_skips_a_tick_quietly(
    database: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    async with one_backend(database) as app:
        periodic = app.periodic_registry.periodic_tasks[(POLL_TASK, "detection-poll")]
        deferrer = PeriodicDeferrer(registry=app.periodic_registry)
        await deferrer.defer_jobs([(periodic, 1)])
        before = rollbacks(database)
        caplog.clear()
        await deferrer.defer_jobs([(periodic, timestamp) for timestamp in range(2, 5)])
        skips = [r for r in caplog.records if getattr(r, "action", None) == SKIPPED]
        assert [r.levelno for r in skips] == [logging.DEBUG] * 3
        assert loud(caplog.records) == []
        assert await unique_violations_of(database, app, before) == 0
    assert len(waiting_jobs(database, POLL_LOCK)) == 1


async def test_an_on_demand_deferral_gets_already_enqueued_as_before(
    database: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    async with one_backend(database) as app:
        await ueba.score_users.configure(queueing_lock=ueba.LOCK).defer_async()
        before = rollbacks(database)
        caplog.clear()
        with pytest.raises(AlreadyEnqueued) as refused:
            await ueba.score_users.configure(queueing_lock=ueba.LOCK).defer_async()
        assert str(refused.value) == str(already_enqueued(ueba.LOCK))
        assert str(refused.value) == (
            "Job cannot be enqueued: there is already a job in the queue "
            f"with the queueing lock {ueba.LOCK}"
        )
        await ueba.defer_run()
        assert loud(caplog.records) == []
        assert await unique_violations_of(database, app, before) == 0
    assert len(waiting_jobs(database, ueba.LOCK)) == 1


@pytest.fixture
async def sessions(
    database: str,
) -> AsyncIterator[tuple[async_sessionmaker[AsyncSession], list[str]]]:
    url = make_url(database).set(drivername="postgresql+psycopg")
    engine = create_async_engine(url)
    errors: list[str] = []

    def record(context: ExceptionContext) -> None:
        errors.append(type(context.original_exception).__name__)

    event.listen(engine.sync_engine, "handle_error", record)
    yield async_sessionmaker(engine, expire_on_commit=False), errors
    await engine.dispose()


@pytest.mark.parametrize(
    ("module", "dataset"),
    [(indicators, indicators.DATASET), (advisories, advisories.DATASET)],
    ids=["indicators", "advisories"],
)
async def test_a_cti_trigger_queues_once_without_a_refusal(
    database: str,
    sessions: tuple[async_sessionmaker[AsyncSession], list[str]],
    module: ModuleType,
    dataset: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    makers, errors = sessions
    after_silver: Trigger = module.after_silver
    rows: list[tuple[str, Mapping[str, JsonValue]]] = [(dataset, {"instanceId": INSTANCE})]
    caplog.set_level(logging.DEBUG)
    async with makers() as session, session.begin():
        assert await after_silver(session, CTI_CONNECTOR, rows) == [INSTANCE]
    async with makers() as session, session.begin():
        assert await after_silver(session, CTI_CONNECTOR, rows) == []
    assert errors == []
    assert loud(caplog.records) == []
    assert len(waiting_jobs(database, module.queueing_lock(INSTANCE))) == 1


@pytest.mark.parametrize("module", [indicators, advisories], ids=["indicators", "advisories"])
async def test_a_cti_triggers_lost_race_is_still_caught(
    database: str,
    sessions: tuple[async_sessionmaker[AsyncSession], list[str]],
    module: ModuleType,
) -> None:
    makers, errors = sessions
    after_silver: Trigger = module.after_silver
    dataset: str = module.DATASET
    lock: str = module.queueing_lock(INSTANCE)
    rows: list[tuple[str, Mapping[str, JsonValue]]] = [(dataset, {"instanceId": INSTANCE})]
    with psycopg.connect(database) as holder:
        holder.execute(
            "SELECT procrastinate_defer_jobs_v1(ARRAY[ROW('cti', %s, 0, NULL, %s, "
            "'{}'::jsonb, NULL)::procrastinate_job_to_defer_v1])",
            (module.NOW_TASK, lock),
        )

        async def run() -> list[str]:
            async with makers() as session, session.begin():
                return await after_silver(session, CTI_CONNECTOR, rows)

        racing = asyncio.create_task(run())
        await blocked_on_a_lock(database)
        holder.commit()
        assert await racing == []
    assert errors == ["UniqueViolation"]
    assert len(waiting_jobs(database, lock)) == 1
