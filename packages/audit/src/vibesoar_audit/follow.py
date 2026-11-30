"""The writer loop of ``vs-audit append [--follow]``: retries, backoff, never exits silently.

One append runs in one transaction (records and outbox marks together, under the chain's
advisory lock), so running it again after a failure is safe: an event that was chained is
marked and is not chained twice, an event that was not is chained by the next attempt.

- A transient error (deadlock ``40P01``, serialization failure ``40001``, lock timeout
  ``55P03``, lost connection) runs the transaction again with jittered exponential backoff,
  up to ``attempts`` times.
- With ``--follow`` the loop never exits on a database error: it writes one JSON line to
  stderr (event name, reason, error class, counts; never payload values) and tries again
  after a backoff that grows up to ``MAX_BACKOFF_SECONDS``.
"""

import json
import random
import sys
import time
from collections.abc import Callable
from typing import Protocol, TextIO

from sqlalchemy import Engine
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError, SQLAlchemyError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError
from sqlalchemy.orm import Session

from vibesoar_audit.writer import append_all

MAX_BACKOFF_SECONDS = 30.0


class Append(Protocol):
    """``writer.append_all``: chain every pending event in the session's transaction."""

    def __call__(
        self, session: Session, *, role: str | None, batch: int, chain_id: str | None
    ) -> int: ...


_SERVER_GONE = frozenset({"57P01", "57P02", "57P03"})
_rng = random.SystemRandom()


def transient_reason(error: BaseException) -> str | None:
    """``deadlock``, ``serialization``, ``lock_timeout`` or ``connection`` when the
    transaction may simply run again; ``None`` otherwise."""
    if isinstance(error, PoolTimeoutError | ConnectionError):
        return "connection"
    if not isinstance(error, DBAPIError):
        return None
    if error.connection_invalidated:
        return "connection"
    raw = getattr(error.orig, "sqlstate", None)
    state = raw if isinstance(raw, str) else None
    reasons = {"40P01": "deadlock", "40001": "serialization", "55P03": "lock_timeout"}
    if state in reasons:
        return reasons[state]
    if state is not None and (state.startswith("08") or state in _SERVER_GONE):
        return "connection"
    if state is None and isinstance(error, OperationalError | InterfaceError):
        return "connection"
    return None


def backoff(attempt: int, *, base: float = 0.1, cap: float = 5.0) -> float:
    """Half to all of ``base * 2^(attempt-1)`` seconds, at most ``cap``."""
    return min(cap, base * 2.0 ** max(attempt - 1, 0)) * _rng.uniform(0.5, 1.0)


def _log(stream: TextIO, event: str, **fields: str | int | float) -> None:
    stream.write(json.dumps({"event": event, **fields}, sort_keys=True) + "\n")
    stream.flush()


def append_once(
    engine: Engine,
    *,
    role: str | None,
    batch: int,
    chain_id: str | None,
    attempts: int = 6,
    sleep: Callable[[float], None] = time.sleep,
    log: TextIO = sys.stderr,
    append: Append = append_all,
) -> int:
    """Chain every pending event in one transaction, retried after transient errors.
    Returns how many records were appended; raises the last error when ``attempts``
    are used up or the error is not transient."""
    attempt = 0
    while True:
        attempt += 1
        try:
            with Session(engine) as session, session.begin():
                return append(session, role=role, batch=batch, chain_id=chain_id)
        except SQLAlchemyError as error:
            reason = transient_reason(error)
            if reason is None or attempt >= attempts:
                raise
            _log(
                log,
                "audit.append_retry",
                reason=reason,
                attempt=attempt,
                error=type(error).__name__,
            )
            sleep(backoff(attempt))


def follow(
    engine: Engine,
    *,
    role: str | None,
    batch: int,
    chain_id: str | None,
    interval: float,
    attempts: int = 6,
    sleep: Callable[[float], None] = time.sleep,
    keep_going: Callable[[], bool] = lambda: True,
    out: TextIO = sys.stdout,
    log: TextIO = sys.stderr,
    append: Append = append_all,
) -> None:
    """Poll the outbox every ``interval`` seconds while ``keep_going()``; survive every
    database error (logged, then backoff)."""
    failed = 0
    while keep_going():
        try:
            count = append_once(
                engine,
                role=role,
                batch=batch,
                chain_id=chain_id,
                attempts=attempts,
                sleep=sleep,
                log=log,
                append=append,
            )
        except SQLAlchemyError as error:
            failed += 1
            _log(
                log,
                "audit.append_failed",
                reason=transient_reason(error) or "error",
                error=type(error).__name__,
                failed_passes=failed,
            )
            sleep(backoff(failed, base=max(interval, 0.1), cap=MAX_BACKOFF_SECONDS))
            continue
        if failed:
            _log(log, "audit.append_recovered", failed_passes=failed)
        failed = 0
        if count:
            out.write(f"appended {count} records\n")
            out.flush()
        sleep(interval)
