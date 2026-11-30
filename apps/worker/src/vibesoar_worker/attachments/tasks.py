"""Procrastinate task that scans a document attachment, with retries and backoff.

The API defers it in the comment's transaction (AT-003), by name, with the queueing lock
``scan:<attachment id>:<sha256>`` (:func:`vibesoar_worker.attachments.scan.idempotency_key`),
so at most one job waits per document.
"""

import contextlib
from uuid import UUID

import procrastinate
from procrastinate import JobContext, RetryStrategy

from vibesoar_contracts.base import ContractModel
from vibesoar_contracts.ids import Uuid
from vibesoar_worker.app import app
from vibesoar_worker.attachments import runtime
from vibesoar_worker.attachments.scan import StepOutcome, idempotency_key, scan_once

TASK_NAME = "vibesoar.attachments.scan_attachment"
"""Stable name: the API defers it by name."""
TASK_ALIAS = "scan_attachment"
"""The short name of the backlog; a job deferred under it runs the same task."""
QUEUE = "attachments"
MAX_RETRIES = 3
"""So at most four attempts; after the last, the document is held as ``failed``."""
BACKOFF_BASE_SECONDS = 5
"""Waits 5, 25 and 125 seconds between attempts: long enough for clamd to restart."""


class ScanRetryError(Exception):
    """The scan failed and is tried again. Carries a reason code only."""


RETRY_STRATEGY = RetryStrategy(
    max_attempts=MAX_RETRIES,
    exponential_wait=BACKOFF_BASE_SECONDS,
    retry_exceptions={ScanRetryError},
)


class ScanJob(ContractModel):
    """The job payload, validated when it comes off the queue."""

    attachment_id: Uuid


def is_final_attempt(previous_attempts: int) -> bool:
    return previous_attempts >= MAX_RETRIES


@app.task(
    name=TASK_NAME,
    aliases=[TASK_ALIAS],
    queue=QUEUE,
    retry=RETRY_STRATEGY,
    pass_context=True,
)
async def scan_attachment(context: JobContext, attachment_id: str) -> None:
    job = ScanJob(attachment_id=attachment_id)
    step = await scan_once(
        runtime.get_sessions(),
        runtime.get_scanner(),
        UUID(job.attachment_id),
        final_attempt=is_final_attempt(context.job.attempts),
        breaker=runtime.get_breaker(),
    )
    if step.outcome is StepOutcome.RETRY:
        raise ScanRetryError(step.reason or "failed")


async def defer_scan(attachment_id: UUID, sha256: str) -> None:
    """Queue a scan from Python (the worker, tests). One waiting job per document."""
    with contextlib.suppress(procrastinate.exceptions.AlreadyEnqueued):
        await scan_attachment.configure(
            queueing_lock=idempotency_key(attachment_id, sha256)
        ).defer_async(attachment_id=str(attachment_id))
