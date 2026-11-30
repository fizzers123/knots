"""Transient database errors, jittered backoff and JSON logs for the long-running loops.

Used by the outbox-to-activity consumer and the identity reconciler. A transient error is
one where running the same transaction again is the right answer: a deadlock (``40P01``),
a serialization failure (``40001``), a lock wait that timed out (``55P03``) or a lost
connection (SQLSTATE class ``08``, ``57P01`` to ``57P03``, an invalidated connection or a
pool timeout). Everything else is a bug or bad data and is not retried blindly.
"""

import logging
import random
from dataclasses import dataclass

from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from vibesoar_db.logs import configure_process_logging

DEADLOCK = "40P01"
SERIALIZATION_FAILURE = "40001"
LOCK_NOT_AVAILABLE = "55P03"
ADMIN_SHUTDOWN = "57P01"
CRASH_SHUTDOWN = "57P02"
CANNOT_CONNECT_NOW = "57P03"
SERVER_GONE = frozenset({ADMIN_SHUTDOWN, CRASH_SHUTDOWN, CANNOT_CONNECT_NOW})

_rng = random.SystemRandom()


def sqlstate(error: BaseException) -> str | None:
    """The SQLSTATE of a driver error, also when SQLAlchemy wrapped it."""
    cause = error.orig if isinstance(error, DBAPIError) else error
    state = getattr(cause, "sqlstate", None)
    return state if isinstance(state, str) else None


def _is_broken_connection_without_sqlstate(error: DBAPIError) -> bool:
    """psycopg reports a closed or broken connection without a SQLSTATE."""
    return isinstance(error, OperationalError | InterfaceError)


def transient_reason(error: BaseException) -> str | None:
    """``deadlock``, ``serialization``, ``lock_timeout`` or ``connection`` when the
    transaction may simply run again; ``None`` otherwise."""
    if isinstance(error, PoolTimeoutError | ConnectionError):
        return "connection"
    if not isinstance(error, DBAPIError):
        return None
    if error.connection_invalidated:
        return "connection"
    state = sqlstate(error)
    if state == DEADLOCK:
        return "deadlock"
    if state == SERIALIZATION_FAILURE:
        return "serialization"
    if state == LOCK_NOT_AVAILABLE:
        return "lock_timeout"
    if state is not None and (state.startswith("08") or state in SERVER_GONE):
        return "connection"
    if state is None and _is_broken_connection_without_sqlstate(error):
        return "connection"
    return None


@dataclass(frozen=True)
class RetryPolicy:
    """How often one transaction is retried, and the jittered exponential backoff."""

    attempts: int = 6
    base_seconds: float = 0.05
    cap_seconds: float = 5.0

    def delay(self, attempt: int) -> float:
        """Seconds to wait after failed attempt ``attempt`` (1-based): half to all of
        ``base * 2^(attempt-1)``, at most ``cap``. The jitter keeps concurrent writers
        that lost the same deadlock from colliding again."""
        ceiling = min(self.cap_seconds, self.base_seconds * 2.0 ** max(attempt - 1, 0))
        return ceiling * _rng.uniform(0.5, 1.0)


def configure_json_logs(level: int = logging.INFO) -> None:
    """Structured JSON logs on stdout (NFR-15) for a worker process: the one value-free
    setup of every KNOTS process (AN-080, ``vibesoar_db.logs``). Callers log ids, counts
    and error class names only; a library's line keeps no message argument and no
    exception text, an uncaught error is logged by class and reason code."""
    configure_process_logging(level=level)
