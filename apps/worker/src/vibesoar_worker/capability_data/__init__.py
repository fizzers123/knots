"""The Gold runtime (ADR 0021 sections 1 and 5, ND11, NB-034): one long-lived kernel per
capability running its ``gold.ipynb`` through the kernel host, ticked after a Silver change
of an input (debounced) and on its schedule, writing ``gold_records`` validated against
``vibesoar_contracts.capability_data``; and the equivalence shadow that is the evidence of a
capability switch. See ``README.md``.

Importing this package starts nothing: it registers the task
``vibesoar.notebooks.gold_equivalence`` on queue ``notebooks``. A Gold runtime runs only
where the process's kernel host is built with :meth:`GoldRuntime.catalog` and
:meth:`GoldRuntime.ports` and then started with :meth:`GoldRuntime.start`.
"""

from vibesoar_worker.capability_data.catalog import (
    BaselineNotebooks,
    GoldNotebook,
    ProdNotebooks,
    SilverSchedule,
    StaticNotebooks,
)
from vibesoar_worker.capability_data.equivalence import Consumer, EquivalenceContext, register
from vibesoar_worker.capability_data.notify import (
    SILVER_CHANNEL,
    SilverChange,
    notify_silver_changed,
)
from vibesoar_worker.capability_data.runtime import GoldRuntime, GoldTickResult, GoldTickStatus
from vibesoar_worker.capability_data.settings import GoldSettings
from vibesoar_worker.capability_data.tasks import EQUIVALENCE_TASK, register_tasks

register_tasks()

__all__ = [
    "EQUIVALENCE_TASK",
    "SILVER_CHANNEL",
    "BaselineNotebooks",
    "Consumer",
    "EquivalenceContext",
    "GoldNotebook",
    "GoldRuntime",
    "GoldSettings",
    "GoldTickResult",
    "GoldTickStatus",
    "ProdNotebooks",
    "SilverChange",
    "SilverSchedule",
    "StaticNotebooks",
    "notify_silver_changed",
    "register",
]
