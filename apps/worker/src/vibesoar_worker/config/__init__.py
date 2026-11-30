"""Loading the active RBAC version in the worker, per-task snapshots (CF-021, ADR 0017).

See ``README.md``. The loader (``core``, the same files as ``vibesoar_api.config_runtime``)
polls ``config_activations`` at most every 5 s and verifies a version in this process
before it decides. Every job runs under one snapshot (:meth:`WorkerConfigRuntime.middleware`,
a Procrastinate worker middleware): ``active_policy()`` is the loaded version for the whole
job, and every outbox event the job writes carries its ``policyVersion`` (``stamp``).
With no loadable version a job is refused (it fails and is retried) and ``/readyz``
answers ``config_unavailable``.

This module registers no task. Importing it installs the ``policyVersion`` hook, which
does nothing outside a job's snapshot.
"""

from vibesoar_worker.config import stamp as _stamp
from vibesoar_worker.config.core.context import activate, current_snapshot, shadow_decide
from vibesoar_worker.config.core.in_flight import (
    deciding,
    policy_of,
    stricter_policy,
    submission_label,
)
from vibesoar_worker.config.core.loader import ConfigLoader
from vibesoar_worker.config.core.settings import ConfigRuntimeSettings
from vibesoar_worker.config.runtime import ConfigUnavailableError, WorkerConfigRuntime

__all__ = [
    "ConfigLoader",
    "ConfigRuntimeSettings",
    "ConfigUnavailableError",
    "WorkerConfigRuntime",
    "activate",
    "current_snapshot",
    "deciding",
    "policy_of",
    "shadow_decide",
    "stricter_policy",
    "submission_label",
]

_stamp.install()
