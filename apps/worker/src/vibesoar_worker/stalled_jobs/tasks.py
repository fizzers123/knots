"""Procrastinate periodic task: the stalled-job recovery, every 15 seconds (FT-092).

A recreated worker leaves its running job ``doing``; the stalled job is found once the dead
worker's heartbeat is older than 30 s, so signal intake runs again at most about 45 s after
the new worker started. ``lock`` and ``queueing_lock`` keep one recovery at a time and at
most one waiting.
"""

from vibesoar_worker.app import app
from vibesoar_worker.stalled_jobs.recovery import TASK_NAME, recover

QUEUE = "maintenance"
CRON = "* * * * * */15"
"""Every 15 seconds (the sixth column is seconds)."""
LOCK = "stalled-jobs-recover"
PERIODIC_ID = "stalled-jobs-recover"


@app.periodic(cron=CRON, periodic_id=PERIODIC_ID, queueing_lock=LOCK)
@app.task(name=TASK_NAME, queue=QUEUE, lock=LOCK)
async def recover_stalled_jobs(timestamp: int) -> None:
    """``timestamp`` is the schedule slot; the recovery always looks at the heartbeats now."""
    del timestamp
    await recover(app.job_manager)
