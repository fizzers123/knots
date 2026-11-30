"""``vibesoar.notebooks.gold_equivalence`` (NB-034): the worker side of an equivalence run.

The API queues it on queue ``notebooks`` when a platform admin starts a run
(``vibesoar_api.notebooks.switch.start_equivalence``) with exactly these args, in the
API's JSON names: ``runId``, ``capability``, ``goldVersion``, ``requestedBy``,
``startedAt``, ``justification``. The task's keyword arguments are those names, so the job
binds (``apps/api/tests/notebooks/test_job_args.py`` binds every notebook job to its task;
NB-024 found jobs that never bound). Every arg is validated again here
(:class:`~.equivalence.EquivalenceJob`); a job that fails is logged without a value and
dropped, never retried into a row.

**Consumers that cannot register at import.** A J4 consumer whose module the kernel host's
imports reach (the enrichment imports the inventory, and this package imports the kernel
host, the flows and so the enrichment) would import this package while it is half
initialised. Such a consumer exposes a registration function instead; :data:`REGISTRATIONS`
lists them, and the task calls each (idempotent) before it evaluates.
"""

from collections.abc import Callable
from typing import Final

import procrastinate

from vibesoar_worker.capability_data.equivalence import (
    parse_job,
    repository_loader,
    run_equivalence,
)

EQUIVALENCE_TASK: Final = "vibesoar.notebooks.gold_equivalence"
QUEUE: Final = "notebooks"


def _inventory_sync() -> object:
    """NB-043: ticketing's consumer ``inventory-sync``."""
    from vibesoar_worker.inventory.service import register_consumer

    return register_consumer()


def _firewall_inventory() -> object:
    """NB-042: firewall_policy's consumer ``firewall-inventory``."""
    from vibesoar_worker.capability_data.firewall import register_firewall_inventory

    return register_firewall_inventory()


def _enrichment() -> object:
    """NB-092: the consumers ``enrichment-sandbox`` (sandbox) and
    ``enrichment-vulnerabilities``."""
    from vibesoar_worker.enrichment.gold import register_consumers

    register_consumers()
    return None


REGISTRATIONS: Final[tuple[Callable[[], object], ...]] = (
    _inventory_sync,
    _firewall_inventory,
    _enrichment,
)
"""The registration functions of the consumers that register late (one per Gold issue)."""


def register_consumers() -> None:
    """Register every late consumer (each registration is idempotent by name)."""
    for registration in REGISTRATIONS:
        registration()


async def gold_equivalence_task(
    runId: str,  # noqa: N803 - the API's JSON names are the job's args
    capability: str,
    goldVersion: int,  # noqa: N803 - the API's JSON names are the job's args
    requestedBy: str,  # noqa: N803 - the API's JSON names are the job's args
    startedAt: str,  # noqa: N803 - the API's JSON names are the job's args
    justification: str,
) -> None:
    job = parse_job(
        {
            "runId": runId,
            "capability": capability,
            "goldVersion": goldVersion,
            "requestedBy": requestedBy,
            "startedAt": startedAt,
            "justification": justification,
        }
    )
    if job is None:
        return
    from vibesoar_worker.notebooks.jobs import worker_context

    register_consumers()
    context = worker_context()
    await run_equivalence(job, context.sessions, repository_loader(context.repository))


def register_tasks(app: procrastinate.App | None = None) -> None:
    """Register the task on the worker's app (idempotent)."""
    if app is None:
        from vibesoar_worker.app import app as worker_app

        app = worker_app
    if EQUIVALENCE_TASK not in app.tasks:
        app.task(name=EQUIVALENCE_TASK, queue=QUEUE)(gold_equivalence_task)


__all__ = [
    "EQUIVALENCE_TASK",
    "QUEUE",
    "REGISTRATIONS",
    "gold_equivalence_task",
    "register_consumers",
    "register_tasks",
]
