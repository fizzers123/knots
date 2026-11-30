"""Notebook flows for the data flow (KN-014, ADR 0011), and the automation triggers.

Importing the package (the worker does, to register the tasks) also registers a
flow-backed normaliser for every signal source (``normaliser.install``): a source whose
flow is enabled and promoted runs it, any other source keeps its built-in normaliser.
Nothing touches the database until the first batch. See ``README.md``.
"""

from vibesoar_worker.flows import decision_tasks, tasks
from vibesoar_worker.flows.normaliser import FlowNormaliser, SyncRuntime, install

install()

__all__ = ["FlowNormaliser", "SyncRuntime", "decision_tasks", "install", "tasks"]
