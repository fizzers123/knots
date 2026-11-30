"""The advisory step right after Silver (AN-033): a report of an advisory collection never
waits for the 15-minute schedule once Silver holds it.

``silver_records.store.commit`` calls :func:`after_silver` in the transaction that commits a
Silver run (the call is a contract change of AN-033, ``an033-contract-2.diff``). For the
source ``taxii-cti`` whose run wrote ``cti_reports``, it queues
``vibesoar.cti.advisories.now`` once per instance of those rows, in the same transaction:
the job exists exactly when the rows are committed, never for a rollback.

**Idempotency.** As ``cti_indicators.trigger``: the job's queueing lock is
``cti-advisories:<instance>``, so while one job of an instance waits, a second trigger
queues nothing; every run, triggered or scheduled, holds the task lock ``cti-advisories``
and the step's advisory lock, and a report is created once by its event id (``sync``).
"""

import re
from collections.abc import Iterable, Mapping
from typing import Final

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.cti import CTI_CONNECTOR
from vibesoar_worker.queueing import defer_in_session

NOW_TASK: Final = "vibesoar.cti.advisories.now"
QUEUE: Final = "cti"
DATASET: Final = "cti_reports"
TASK_LOCK: Final = "cti-advisories"
LOCK_PREFIX: Final = "cti-advisories:"
INSTANCE: Final = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")


def queueing_lock(instance_id: str) -> str:
    """The idempotency key of one instance's triggered run."""
    return f"{LOCK_PREFIX}{instance_id}"


def instances_of(source: str, rows: Iterable[tuple[str, Mapping[str, JsonValue]]]) -> list[str]:
    """The instances of the CTI report rows a Silver run of ``source`` wrote."""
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
    """Queue the run of every instance the Silver run wrote reports of, in the caller's
    transaction; the instances it queued for (one already waiting is not queued again: that
    job reads these rows too)."""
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
