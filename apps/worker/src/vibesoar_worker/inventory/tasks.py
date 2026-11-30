"""Procrastinate tasks: sync the inventory on demand and every 15 minutes."""

import procrastinate

from vibesoar_contracts.base import ContractModel
from vibesoar_worker.app import app
from vibesoar_worker.inventory import runtime

TASK_NAME = "vibesoar.inventory.sync"
PERIODIC_TASK_NAME = "vibesoar.inventory.sync_periodic"
QUEUE = "inventory"
LOCK = "inventory-sync"
"""At most one sync waits at a time."""
SYNC_CRON = "*/15 * * * *"
PERIODIC_ID = "inventory-sync"


class SyncJob(ContractModel):
    """The job payload, validated when it comes off the queue. No fields today."""


@app.task(name=TASK_NAME, queue=QUEUE)
async def sync_inventory() -> None:
    SyncJob()
    service = await runtime.get_service()
    await service.run()


@app.periodic(cron=SYNC_CRON, periodic_id=PERIODIC_ID)
@app.task(name=PERIODIC_TASK_NAME, queue=QUEUE, queueing_lock=LOCK)
async def sync_inventory_periodic(timestamp: int) -> None:
    """The schedule slot ``timestamp`` is unused: the sync always reads the current CMDB."""
    del timestamp
    service = await runtime.get_service()
    await service.run()


async def defer_sync() -> bool:
    """Queue a sync now. ``False`` if one is already waiting."""
    try:
        await sync_inventory.configure(queueing_lock=LOCK).defer_async()
    except procrastinate.exceptions.AlreadyEnqueued:
        return False
    return True
