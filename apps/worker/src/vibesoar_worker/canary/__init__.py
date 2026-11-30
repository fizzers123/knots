"""PROD canaries, test data and the trigger for rollbacks (LIVE LV-013, ADR 0015).

Importing the package (the worker does) registers the tasks ``vibesoar.canary.schedule``,
``vibesoar.canary.watch`` and ``vibesoar.canary.advance`` (AN-104). See ``README.md``.
"""

from vibesoar_worker.canary import tasks
from vibesoar_worker.canary.definitions import CanaryCatalog, CanaryDefinition, default_catalog
from vibesoar_worker.canary.injector import (
    CanaryInjector,
    InjectionError,
    SourceInjector,
    WorldClient,
    WorldInjector,
)
from vibesoar_worker.canary.runner import CanaryRunner, CanarySettings
from vibesoar_worker.canary.service import CanaryService

__all__ = [
    "CanaryCatalog",
    "CanaryDefinition",
    "CanaryInjector",
    "CanaryRunner",
    "CanaryService",
    "CanarySettings",
    "InjectionError",
    "SourceInjector",
    "WorldClient",
    "WorldInjector",
    "default_catalog",
    "tasks",
]
