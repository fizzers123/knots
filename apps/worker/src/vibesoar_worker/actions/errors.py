"""Errors of the action engine. Messages never contain parameters or credentials."""


class ActionEngineError(Exception):
    pass


class RunNotFoundError(ActionEngineError, LookupError):
    pass


class IdempotencyConflictError(ActionEngineError):
    """The key is already used by a run with a different action, ticket, requester or params."""


class InvalidRunStateError(ActionEngineError):
    pass


class FourEyesViolationError(ActionEngineError, PermissionError):
    """The requester tried to approve, or one person tried to approve twice (NFR-05)."""


class InvalidReferenceError(ActionEngineError, ValueError):
    """The ticket or the requesting user does not exist."""


class RetryableActionError(ActionEngineError):
    """Raised from the queue task so that Procrastinate retries with backoff."""
