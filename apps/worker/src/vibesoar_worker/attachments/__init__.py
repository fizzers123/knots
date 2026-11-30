"""Comment attachments in the worker (AT-004, ADR 0023 A5): scan documents.

Importing this package registers the task ``vibesoar.attachments.scan_attachment`` (alias
``scan_attachment``) on the queue ``attachments``. See ``README.md`` in this folder.
"""

from vibesoar_worker.attachments.scan import (
    CLEAN_EVENT,
    FAILED_EVENT,
    INFECTED_EVENT,
    ScannerBreaker,
    ScanStep,
    StepOutcome,
    idempotency_key,
    infected_note,
    scan_once,
)
from vibesoar_worker.attachments.tasks import (
    MAX_RETRIES,
    QUEUE,
    TASK_ALIAS,
    TASK_NAME,
    ScanJob,
    ScanRetryError,
    defer_scan,
    scan_attachment,
)

__all__ = [
    "CLEAN_EVENT",
    "FAILED_EVENT",
    "INFECTED_EVENT",
    "MAX_RETRIES",
    "QUEUE",
    "TASK_ALIAS",
    "TASK_NAME",
    "ScanJob",
    "ScanRetryError",
    "ScanStep",
    "ScannerBreaker",
    "StepOutcome",
    "defer_scan",
    "idempotency_key",
    "infected_note",
    "scan_attachment",
    "scan_once",
]
