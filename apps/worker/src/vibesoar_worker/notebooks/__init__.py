"""Notebook tests, replays and scenarios in the worker (ADR 0021, NB-016).

The checks of a notebook version by kind (``docs/history/notebooks/NOTEBOOKS_BACKLOG.md``
section 5): its test at 100 % line coverage in the sandbox (``unit.py``), the replay, TEST
pipeline, generated checks and connector scenarios of a notebook that declares requests
(``requests.py``), the flow scenarios and TEST pipeline of a notebook of a flow kind
(``flowkinds.py``), the jobs that fill the API's run rows (``jobs.py``) and
``make notebooks-test`` (``cli.py``). See ``README.md``.

The worker imports this package at start-up like every feature module, which registers the
jobs on queue ``notebooks`` (``jobs.register_tasks``).
"""

from vibesoar_worker.notebooks.jobs import (
    PIPELINE_TASK,
    QUEUE,
    SCENARIOS_TASK,
    TEST_VERSION_TASK,
    TESTS_TASK,
    register_tasks,
)

register_tasks()

__all__ = [
    "PIPELINE_TASK",
    "QUEUE",
    "SCENARIOS_TASK",
    "TESTS_TASK",
    "TEST_VERSION_TASK",
    "register_tasks",
]
