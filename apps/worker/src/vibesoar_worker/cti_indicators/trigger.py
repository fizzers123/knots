"""The sync right after Silver (AN-032, review point 2): a revocation never waits for the
5-minute schedule once Silver holds it.

``silver_records.store.commit`` calls :func:`after_silver` in the transaction that commits a
Silver run. For the source ``taxii-cti`` whose run wrote ``cti_indicators``, it queues
``vibesoar.cti.indicators.now`` once per instance of those rows, in the same transaction:
the job exists exactly when the rows are committed, never for a rollback.

**Idempotency.** The job's queueing lock is ``cti-indicators:<instance>``: while one job of
an instance waits, a second trigger queues nothing (procrastinate refuses the duplicate,
and the refusal is swallowed in a savepoint). Every run of the sync, triggered or
scheduled, also holds the task lock ``cti-indicators``, so runs never overlap, and the sync
compares states under row locks, so a run after another finds no change and writes
nothing twice. The 5-minute schedule (``tasks.py``) stays as the fallback.
"""

import re
from collections.abc import Iterable, Mapping
from typing import Final

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import CTI_CONNECTOR
from vibesoar_worker.queueing import defer_in_session

NOW_TASK: Final = "vibesoar.cti.indicators.now"
QUEUE: Final = "cti"
DATASET: Final = "cti_indicators"
TASK_LOCK: Final = "cti-indicators"
"""The task lock both tasks hold (``tasks.PERIODIC_ID``): runs never overlap."""
LOCK_PREFIX: Final = "cti-indicators:"
INSTANCE: Final = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")


def queueing_lock(instance_id: str) -> str:
    """The idempotency key of one instance's triggered sync."""
    return f"{LOCK_PREFIX}{instance_id}"


def instances_of(source: str, rows: Iterable[tuple[str, Mapping[str, JsonValue]]]) -> list[str]:
    """The instances of the CTI indicator rows a Silver run of ``source`` wrote."""
    if source != CTI_CONNECTOR:
        return []
    found = {
        str(document.get("instanceId"))
        for dataset, document in rows
        if dataset == DATASET and INSTANCE.match(str(document.get("instanceId")))
    }
    return sorted(found)


async def after_silver(
    session: AsyncSession, source: str, rows: Iterable[tuple[str, Mapping[str, JsonValue]]]
) -> list[str]:
    """Queue the sync of every instance the run wrote, in the caller's transaction; the
    instances it queued for (an instance already waiting is not queued again: that job
    reads these rows too)."""
    queued: list[str] = []
    for instance_id in instances_of(source, rows):
        try:
            async with session.begin_nested():
                job_id = await defer_in_session(
                    session,
                    queue=QUEUE,
                    task_name=NOW_TASK,
                    lock=TASK_LOCK,
                    queueing_lock=queueing_lock(instance_id),
                    args={"instance_id": instance_id},
                )
        except IntegrityError:
            continue
        if job_id is not None:
            queued.append(instance_id)
    return queued
