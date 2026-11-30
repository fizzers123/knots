"""Procrastinate tasks: score on demand and every hour."""

import procrastinate

from vibesoar_contracts.base import ContractModel
from vibesoar_worker.app import app
from vibesoar_worker.ueba import runtime

TASK_NAME = "vibesoar.ueba.score_users"
PERIODIC_TASK_NAME = "vibesoar.ueba.score_users_hourly"
QUEUE = "ueba"
LOCK = "ueba-run"
"""At most one run waits at a time."""


class ScoreUsersJob(ContractModel):
    """The job payload, validated when it comes off the queue. No fields today."""


@app.task(name=TASK_NAME, queue=QUEUE)
async def score_users() -> None:
    ScoreUsersJob()
    service = await runtime.get_service()
    await service.run()


@app.periodic(cron="17 * * * *", periodic_id="ueba-hourly")
@app.task(name=PERIODIC_TASK_NAME, queue=QUEUE, queueing_lock=LOCK)
async def score_users_hourly(timestamp: int) -> None:
    del timestamp
    service = await runtime.get_service()
    await service.run()


async def defer_run() -> None:
    try:
        await score_users.configure(queueing_lock=LOCK).defer_async()
    except procrastinate.exceptions.AlreadyEnqueued:
        return
