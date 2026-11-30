"""The advisory step right after Silver (AN-033): a Silver run of ``taxii-cti`` that wrote
report rows queues ``vibesoar.cti.advisories.now`` once per instance (the queueing lock is
the idempotency key), and that job alone creates the advisory."""

from typing import Final

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.base import JsonValue
from vibesoar_worker.cti_advisories import tasks, trigger

from .support import NOW, advisories, collections, served, service, silver, write_silver

JOBS: Final = text(
    "SELECT id, args, lock FROM procrastinate_jobs "
    "WHERE queueing_lock = :key AND status = 'todo' ORDER BY id"
)
ROWS: Final[list[tuple[str, dict[str, JsonValue]]]] = [("cti_reports", {"instanceId": "cti-mock"})]


async def test_two_triggers_queue_one_run_and_the_run_creates_the_advisory(
    owner: async_sessionmaker[AsyncSession], system: async_sessionmaker[AsyncSession]
) -> None:
    await write_silver(system, silver(await served(service(), "standard"), "standard"))
    for _ in range(2):
        async with system() as session, session.begin():
            await trigger.after_silver(session, "taxii-cti", ROWS)
    async with owner() as session:
        jobs = (await session.execute(JOBS, {"key": trigger.queueing_lock("cti-mock")})).all()
    assert [(dict(args), lock) for _, args, lock in jobs] == [
        ({"instance_id": "cti-mock"}, trigger.TASK_LOCK)
    ]
    tasks.configure(system, clock=lambda: NOW, collections=lambda: collections("standard"))
    await tasks.advisories_now("cti-mock")
    assert len(await advisories(owner)) == 1


async def test_a_triggered_job_refuses_what_is_not_an_instance_id() -> None:
    with pytest.raises(ValueError, match="instance"):
        await tasks.advisories_now("Not An Instance")
