"""``vibesoar.silver.run_batch`` (NB-036): a Silver batch that kept failing in its process,
from the durable queue.

The job holds the batch's **keys only** (source, operation, read time and the sealed
items' ``[receivedAt, id]``), never a value: no payload leaves Bronze for the jobs table.
The task reads the items back from their seals (``readback.load_batch``; a seal without
its payload is counted, never hidden) and runs the batch again (``SilverRuntime.handle``,
``durable``). The queueing lock is the sealed set's hash (``silver:<hash>``), so one batch
waits once; a batch run twice writes nothing twice (records are kept when unchanged, a
rejection is inserted once). A batch still failing raises, so Procrastinate tries it again
with a backoff (``RETRY_STRATEGY``) and then keeps the job as failed.

The job also holds the read's seal-refused counts (reject codes and counts, AN-050). A
``taxii-cti`` batch that fails its **last** attempt is given up
(``SilverRuntime.abandon``): its read's ``cti.ingested`` with the counts so far and a code;
a batch whose seals all lost their payload is given up at once (``silver_unrecoverable``).
"""

import contextlib
from datetime import datetime
from typing import Final
from uuid import UUID

import procrastinate
from procrastinate import JobContext, RetryStrategy
from pydantic import Field, JsonValue

from vibesoar_connector_sdk.stix.counts import reason_counts
from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.ids import ConnectorId
from vibesoar_worker.app import app
from vibesoar_worker.silver_records import metrics
from vibesoar_worker.silver_records.batch import OPERATIONS, Operation, SealedKey, SilverBatch
from vibesoar_worker.silver_records.readback import load_batch
from vibesoar_worker.silver_records.runtime import DONE

TASK_NAME: Final = "vibesoar.silver.run_batch"
QUEUE: Final = "silver"
MAX_KEYS: Final = 10_000
UNRECOVERABLE: Final = "silver_unrecoverable"
"""The ``cti.ingested`` code of a queued ``taxii-cti`` batch none of whose seals holds its
payload any more."""


class BatchRetryError(Exception):
    """The batch failed again and is tried again later; a code only."""


RETRY_STRATEGY: Final = RetryStrategy(
    max_attempts=5, exponential_wait=10, retry_exceptions={BatchRetryError}
)


class BatchJob(ContractModel):
    """The job's args, validated when the job comes off the queue."""

    source: ConnectorId
    operation: str = Field(pattern=r"^(events|inventory)$")
    observed_at: datetime
    keys: list[tuple[datetime, UUID]] = Field(max_length=MAX_KEYS)
    sealed_refused: dict[str, int] = Field(default_factory=dict, max_length=32)
    """The read's seal-refused items per reject code (AN-050), counts only."""


def lock_of(batch: SilverBatch) -> str:
    return f"silver:{batch.key}"


def is_final_attempt(previous_attempts: int) -> bool:
    """Whether a job that ran ``previous_attempts`` times before runs for the last time."""
    limit = RETRY_STRATEGY.max_attempts
    return limit is None or previous_attempts >= limit


async def run_job(
    source: str,
    operation: str,
    observed_at: str,
    keys: list[list[JsonValue]],
    sealed_refused: dict[str, JsonValue] | None = None,
    *,
    final: bool = False,
) -> None:
    """The task's body: the job's args validated, the batch read back and run. ``final``:
    the job's last attempt, after which a failing batch is given up."""
    job = BatchJob.model_validate(
        {
            "source": source,
            "operation": operation,
            "observedAt": observed_at,
            "keys": keys,
            "sealedRefused": sealed_refused or {},
        }
    )
    refused = tuple(reason_counts(job.sealed_refused).items())
    from vibesoar_worker.silver_records.wiring import process_runtime

    runtime = process_runtime()
    found: Operation = "events" if job.operation == OPERATIONS[0] else "inventory"
    batch = await load_batch(
        runtime.sessions,
        job.source,
        found,
        job.observed_at,
        [SealedKey(received, item) for received, item in job.keys],
        sealed_refused=refused,
    )
    if batch.unrecoverable:
        metrics.UNRECOVERABLE.labels(batch.source).inc(batch.unrecoverable)
    if not batch.items:
        await runtime.abandon(batch, code=UNRECOVERABLE)
        return
    outcome = await runtime.handle(batch, durable=True)
    if outcome not in DONE:
        if final:
            await runtime.abandon(batch)
        else:
            runtime.forget(batch)
        raise BatchRetryError(outcome.partition(":")[0])


@app.task(name=TASK_NAME, queue=QUEUE, retry=RETRY_STRATEGY, pass_context=True)
async def run_batch(
    context: JobContext,
    source: str,
    operation: str,
    observed_at: str,
    keys: list[list[JsonValue]],
    sealed_refused: dict[str, JsonValue] | None = None,
) -> None:
    """``vibesoar.silver.run_batch``: :func:`run_job`, knowing whether this attempt is the
    job's last."""
    attempts = context.job.attempts if context.job is not None else 0
    await run_job(
        source,
        operation,
        observed_at,
        keys,
        sealed_refused,
        final=is_final_attempt(attempts),
    )


async def defer_batch(batch: SilverBatch) -> None:
    """Queue ``batch`` by its keys; one waiting job per sealed set."""
    with contextlib.suppress(procrastinate.exceptions.AlreadyEnqueued):
        await run_batch.configure(queueing_lock=lock_of(batch)).defer_async(
            source=batch.source,
            operation=batch.operation,
            observed_at=batch.observed_at.isoformat(),
            keys=[k.to_json() for k in batch.keys],
            sealed_refused=dict(batch.sealed_refused),
        )


__all__ = [
    "QUEUE",
    "TASK_NAME",
    "BatchJob",
    "BatchRetryError",
    "defer_batch",
    "is_final_attempt",
    "lock_of",
    "run_batch",
    "run_job",
]
