"""The stalled-job recovery of the worker (FT-092, NFR-12).

Importing this package registers the periodic task ``vibesoar.stalled_jobs.recover``
(queue ``maintenance``, every 15 s): the jobs a dead worker left ``doing`` are retried when
their task is idempotent, else failed and logged. See ``recovery.py`` and ``README.md``.
"""

from vibesoar_worker.stalled_jobs.recovery import (
    HEARTBEAT_MAX_AGE_SECONDS,
    IDEMPOTENT_TASKS,
    TASK_NAME,
    Outcome,
    Recovered,
    recover,
)
from vibesoar_worker.stalled_jobs.tasks import QUEUE, recover_stalled_jobs

__all__ = [
    "HEARTBEAT_MAX_AGE_SECONDS",
    "IDEMPOTENT_TASKS",
    "QUEUE",
    "TASK_NAME",
    "Outcome",
    "Recovered",
    "recover",
    "recover_stalled_jobs",
]
