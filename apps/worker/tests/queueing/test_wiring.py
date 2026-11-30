"""AN-088: every task of the worker, and every periodic schedule, defers through
``QuietJobManager``; none takes procrastinate's plain manager.

The tasks are read in a fresh interpreter, as the worker process has them: procrastinate's
builtin tasks are module globals that every ``procrastinate.App`` rebinds to itself, and other
tests of this suite create apps of their own. The worker creates one app only.
"""

import importlib
import json
import subprocess
import sys
from typing import Final

import vibesoar_worker
from vibesoar_worker.app import app
from vibesoar_worker.discovery import discover_task_modules
from vibesoar_worker.queueing import QuietJobManager

POLLERS: Final = {
    ("vibesoar.detection.poll", "detection-poll"),
    ("vibesoar.signals.poll", "signals-poll"),
}

WORKER_TASKS: Final = """
import importlib, json
import vibesoar_worker
from vibesoar_worker.app import app
from vibesoar_worker.discovery import discover_task_modules
from vibesoar_worker.queueing import QuietJobManager
for name in discover_task_modules(vibesoar_worker):
    importlib.import_module(name)
print(json.dumps({
    "tasks": sorted(app.tasks),
    "plain": sorted(
        name for name, task in app.tasks.items()
        if not isinstance(task.configure().job_manager, QuietJobManager)
    ),
}))
"""


def load_tasks() -> None:
    for name in discover_task_modules(vibesoar_worker):
        importlib.import_module(name)


def test_every_task_resolves_the_quiet_manager() -> None:
    run = subprocess.run(  # noqa: S603 - fixed argv
        [sys.executable, "-c", WORKER_TASKS], capture_output=True, check=True, text=True
    )
    found = json.loads(run.stdout)
    assert {name for name, _ in POLLERS} <= set(found["tasks"])
    assert any(name.startswith("builtin:") for name in found["tasks"])
    assert found["plain"] == []


def test_every_periodic_schedule_resolves_the_quiet_manager() -> None:
    load_tasks()
    periodic = app.periodic_registry.periodic_tasks
    assert set(periodic) >= POLLERS
    plain = [
        key
        for key, entry in periodic.items()
        if not isinstance(
            entry.task.configure(**entry.configure_kwargs).job_manager, QuietJobManager
        )
    ]
    assert plain == []


def test_every_lock_holding_deferral_is_among_them() -> None:
    load_tasks()
    holding = {name for name, task in app.tasks.items() if task.queueing_lock is not None} | {
        entry.task.name
        for entry in app.periodic_registry.periodic_tasks.values()
        if entry.configure_kwargs.get("queueing_lock") is not None
    }
    assert {name for name, _ in POLLERS} <= holding
    assert all(
        isinstance(app.tasks[name].configure().job_manager, QuietJobManager) for name in holding
    )
