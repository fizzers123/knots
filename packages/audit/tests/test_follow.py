"""``vs-audit append --follow`` survives deadlocks and lost connections, one record per event."""

import io
import json
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Protocol

import psycopg
import pytest
from sqlalchemy import Connection, Engine, event, func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from vibesoar_audit.follow import append_once, backoff, follow, transient_reason
from vibesoar_audit.writer import verify_database
from vibesoar_db.engine import sync_engine
from vibesoar_db.models import AuditRecord, OutboxEvent

CHAIN = "follow-test"


class MakeEvent(Protocol):
    def __call__(self, *, aggregate_id: str = ...) -> OutboxEvent: ...


@pytest.fixture
def db(fresh_database_url: str) -> Iterator[Engine]:
    engine = sync_engine(fresh_database_url)
    yield engine
    engine.dispose()


def _seed(engine: Engine, make_event: MakeEvent, count: int) -> None:
    with Session(engine) as s, s.begin():
        s.add_all(make_event(aggregate_id=f"SEC-INC-{48213 + i}") for i in range(count))


def _records_per_event(engine: Engine) -> list[int]:
    with Session(engine) as s:
        pending = s.scalar(
            select(func.count())
            .select_from(OutboxEvent)
            .where(OutboxEvent.audit_processed_at.is_(None))
        )
        assert pending == 0
        outbox_ids = [r.details["outboxId"] for r in s.scalars(select(AuditRecord))]
        events = list(s.scalars(select(OutboxEvent.id)))
    return [outbox_ids.count(e) for e in events]


@contextmanager
def _before_insert(engine: Engine, fault: Callable[[Connection], None]) -> Iterator[None]:
    def before(
        conn: Connection,
        cursor: object,
        statement: str,
        parameters: object,
        context: object,
        executemany: bool,
    ) -> None:
        if statement.startswith("INSERT INTO audit_log"):
            fault(conn)

    event.listen(engine, "before_cursor_execute", before)
    try:
        yield
    finally:
        event.remove(engine, "before_cursor_execute", before)


def _terminate(conn: Connection) -> None:
    """Kill the writer's own backend, as a database restart or a network cut would."""
    pid = conn.connection.driver_connection
    assert isinstance(pid, psycopg.Connection)
    url = conn.engine.url.set(drivername="postgresql").render_as_string(hide_password=False)
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute("SELECT pg_terminate_backend(%s)", (pid.info.backend_pid,))


def test_injected_deadlock_is_retried(db: Engine, make_event: MakeEvent) -> None:
    _seed(db, make_event, 3)
    calls = 0

    def deadlock_once(_conn: Connection) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise psycopg.errors.DeadlockDetected("deadlock detected (injected)")

    log = io.StringIO()
    with _before_insert(db, deadlock_once):
        count = append_once(db, role=None, batch=2, chain_id=CHAIN, sleep=lambda _: None, log=log)
    assert count == 3
    assert _records_per_event(db) == [1, 1, 1]
    [line] = log.getvalue().splitlines()
    assert json.loads(line) == {
        "event": "audit.append_retry",
        "reason": "deadlock",
        "attempt": 1,
        "error": "OperationalError",
    }
    with Session(db) as s:
        assert verify_database(s, CHAIN).ok


def test_follow_keeps_running_after_lost_connections(db: Engine, make_event: MakeEvent) -> None:
    """The connection dies twice; with one attempt per pass both passes fail. The loop
    logs them, backs off and then chains every event once."""
    _seed(db, make_event, 2)
    kills = 0

    def kill_twice(conn: Connection) -> None:
        nonlocal kills
        if kills < 2:
            kills += 1
            _terminate(conn)

    passes = iter(range(5))
    out, log = io.StringIO(), io.StringIO()
    with _before_insert(db, kill_twice):
        follow(
            db,
            role=None,
            batch=10,
            chain_id=CHAIN,
            interval=0.0,
            attempts=1,
            sleep=lambda _: None,
            keep_going=lambda: next(passes, None) is not None,
            out=out,
            log=log,
        )
    assert kills == 2
    assert _records_per_event(db) == [1, 1]
    assert out.getvalue() == "appended 2 records\n"
    lines = [json.loads(line) for line in log.getvalue().splitlines()]
    assert [line["event"] for line in lines] == [
        "audit.append_failed",
        "audit.append_failed",
        "audit.append_recovered",
    ]
    assert {line.get("reason") for line in lines[:2]} == {"connection"}
    with Session(db) as s:
        assert verify_database(s, CHAIN).ok


def test_other_errors_are_not_retried(db: Engine, make_event: MakeEvent) -> None:
    _seed(db, make_event, 1)
    calls = 0

    def refuse(_conn: Connection) -> None:
        nonlocal calls
        calls += 1
        raise psycopg.errors.CheckViolation("refused (injected)")

    with _before_insert(db, refuse), pytest.raises(DBAPIError):
        append_once(db, role=None, batch=10, chain_id=CHAIN, sleep=lambda _: None)
    assert calls == 1


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (psycopg.errors.DeadlockDetected("x"), "deadlock"),
        (psycopg.errors.SerializationFailure("x"), "serialization"),
        (psycopg.errors.LockNotAvailable("x"), "lock_timeout"),
        (psycopg.errors.AdminShutdown("x"), "connection"),
        (psycopg.OperationalError("the connection is closed"), "connection"),
        (psycopg.errors.UniqueViolation("x"), None),
    ],
)
def test_transient_reasons(error: psycopg.Error, reason: str | None) -> None:
    assert transient_reason(DBAPIError.instance("SELECT 1", {}, error, psycopg.Error)) == reason


def test_backoff_is_jittered_and_capped() -> None:
    for attempt in range(1, 12):
        ceiling = min(2.0, 0.1 * 2 ** (attempt - 1))
        assert ceiling / 2 <= backoff(attempt, base=0.1, cap=2.0) <= ceiling
