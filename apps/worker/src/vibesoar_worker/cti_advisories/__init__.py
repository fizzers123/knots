"""CTI reports of advisory collections into advisories ``SEC-ADV`` (AN-033, ADR 0030 CT5).
See ``sync.py`` and ``plan.py``.

Importing this package registers ``vibesoar.cti.advisories`` (every 15 minutes) and
``vibesoar.cti.advisories.now`` (queued by a Silver run of the source, ``trigger.py``)."""

from vibesoar_worker.cti_advisories.sync import SyncReport, apply, load
from vibesoar_worker.cti_advisories.tasks import TASK_NAME, advisories, advisories_now, run
from vibesoar_worker.cti_advisories.trigger import NOW_TASK, after_silver

__all__ = [
    "NOW_TASK",
    "TASK_NAME",
    "SyncReport",
    "advisories",
    "advisories_now",
    "after_silver",
    "apply",
    "load",
    "run",
]
