"""Action engine: executes connector actions through the queue (VS-016).

Importing this package registers the ``vibesoar.actions.execute_run`` task.
"""

from vibesoar_worker.actions.errors import (
    ActionEngineError,
    FourEyesViolationError,
    IdempotencyConflictError,
    InvalidReferenceError,
    InvalidRunStateError,
    RetryableActionError,
    RunNotFoundError,
)
from vibesoar_worker.actions.service import ActionService, RequestOutcome, to_contract
from vibesoar_worker.actions.tasks import TASK_NAME, defer_execution, execute_action_run

__all__ = [
    "TASK_NAME",
    "ActionEngineError",
    "ActionService",
    "FourEyesViolationError",
    "IdempotencyConflictError",
    "InvalidReferenceError",
    "InvalidRunStateError",
    "RequestOutcome",
    "RetryableActionError",
    "RunNotFoundError",
    "defer_execution",
    "execute_action_run",
    "to_contract",
]
