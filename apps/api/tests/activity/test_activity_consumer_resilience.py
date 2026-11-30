"""The consumer survives deadlocks and lost connections, and still writes one entry per event.

Root cause of the operator-run deadlock: inserting a note into ``activity_entries`` takes a
``FOR KEY SHARE`` lock on the ticket (foreign key check) and the consumer kept it until the
batch committed. A ticket mutation holds ``FOR UPDATE`` on one ticket and then locks
another; when the consumer's batch had already noted the second ticket and then waited for
the first, both waited for each other.
"""

import asyncio
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import contextmanager, suppress

import psycopg
import pytest
from prometheus_client import REGISTRY
from sqlalchemy import Connection, event, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from vibesoar_api.activity.consumer import Consumer, EventFailedError, drain, process_pending
from vibesoar_api.activity.resilience import RetryPolicy, transient_reason
from vibesoar_api.kernel.events import emit
from vibesoar_db.models import ActivityEntry, OutboxEvent

FIRST = "SEC-INC-48213"
SECOND = "FW-REQ-31402"


async def _emit(engine: AsyncEngine, *ticket_ids: str) -> None:
    async with AsyncSession(engine) as session, session.begin():
        for ticket_id in ticket_ids:
            emit(
                session,
                event_type="ticket.updated",
                aggregate_type="ticket",
                aggregate_id=ticket_id,
                actor_id="rkeller",
                payload={"fields": ["priority"]},
            )


async def _note_count(engine: AsyncEngine) -> int:
    async with AsyncSession(engine) as session:
        return await session.scalar(select(func.count()).select_from(ActivityEntry)) or 0


async def _notes_per_event(engine: AsyncEngine) -> dict[str, int]:
    """How many notes each event yielded, keyed by the event's ticket; all must be marked."""
    async with AsyncSession(engine) as session:
        events = list(await session.scalars(select(OutboxEvent)))
        notes = list(await session.scalars(select(ActivityEntry)))
    assert all(e.activity_processed_at is not None for e in events)
    by_event = {str(e.event_id): e.aggregate_id for e in events}
    counts = dict.fromkeys(by_event.values(), 0)
    for note in notes:
        assert note.event_ref is not None
        counts[by_event[note.event_ref]] += 1
    return counts


async def _lock_waiters(engine: AsyncEngine) -> int:
    async with engine.connect() as conn:
        count = await conn.scalar(
            text(
                "SELECT count(*) FROM pg_stat_activity "
                "WHERE datname = current_database() AND wait_event_type = 'Lock'"
            )
        )
    return int(count or 0)


async def _until_someone_waits(engine: AsyncEngine) -> None:
    for _ in range(200):
        if await _lock_waiters(engine):
            return
        await asyncio.sleep(0.025)
    raise AssertionError("the consumer never waited for the ticket lock")


@pytest.fixture
async def mutation(async_engine: AsyncEngine) -> AsyncIterator[AsyncSession]:
    async with AsyncSession(async_engine) as session:
        yield session


async def test_opposite_lock_order_does_not_deadlock(
    async_engine: AsyncEngine, mutation: AsyncSession
) -> None:
    """A mutation locks SECOND, then FIRST; the consumer's batch notes FIRST, then SECOND.

    Before the fix the consumer held FOR KEY SHARE on FIRST while the mutation waited for
    it: a deadlock.
    """
    await _emit(async_engine, FIRST, SECOND)
    deadlocks = _retries("deadlock")
    async with mutation.begin():
        await mutation.execute(
            text("SELECT id FROM tickets WHERE id = :id FOR UPDATE"), {"id": SECOND}
        )
        consumer = asyncio.create_task(drain(async_engine))
        await _until_someone_waits(async_engine)
        await mutation.execute(
            text("SELECT id FROM tickets WHERE id = :id FOR UPDATE"), {"id": FIRST}
        )
    assert await asyncio.wait_for(consumer, timeout=20) == 2
    assert _retries("deadlock") == deadlocks, "avoided, not retried"
    assert await _notes_per_event(async_engine) == {FIRST: 1, SECOND: 1}


async def test_ticket_is_locked_before_the_actor(
    async_engine: AsyncEngine, mutation: AsyncSession
) -> None:
    """Mutations lock the ticket, then users (identity flows). The note's foreign key
    checks would lock the actor first; the consumer takes the ticket first instead."""
    await _emit(async_engine, SECOND)
    deadlocks = _retries("deadlock")
    async with mutation.begin():
        await mutation.execute(
            text("SELECT id FROM tickets WHERE id = :id FOR UPDATE"), {"id": SECOND}
        )
        consumer = asyncio.create_task(drain(async_engine))
        await _until_someone_waits(async_engine)
        await mutation.execute(text("SELECT id FROM users WHERE id = 'rkeller' FOR UPDATE"))
    assert await asyncio.wait_for(consumer, timeout=20) == 1
    assert _retries("deadlock") == deadlocks, "avoided, not retried"
    assert await _notes_per_event(async_engine) == {SECOND: 1}


def _retries(reason: str) -> float:
    return (
        REGISTRY.get_sample_value("vibesoar_activity_consumer_retries_total", {"reason": reason})
        or 0.0
    )


def _failures(kind: str) -> float:
    return (
        REGISTRY.get_sample_value("vibesoar_activity_consumer_failures_total", {"kind": kind})
        or 0.0
    )


Fault = Callable[[Connection, str], None]


@contextmanager
def _on_note_insert(engine: AsyncEngine, fault: Fault) -> Iterator[None]:
    """Call ``fault`` before every ``INSERT INTO activity_entries`` of ``engine``."""

    def before(
        conn: Connection,
        cursor: object,
        statement: str,
        parameters: object,
        context: object,
        executemany: bool,
    ) -> None:
        if statement.startswith("INSERT INTO activity_entries"):
            fault(conn, statement)

    event.listen(engine.sync_engine, "before_cursor_execute", before)
    try:
        yield
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", before)


FAST = RetryPolicy(attempts=6, base_seconds=0.01, cap_seconds=0.05)


async def test_injected_deadlock_is_retried_with_one_entry_per_event(
    async_engine: AsyncEngine,
) -> None:
    """The second note of the batch hits a deadlock: the whole batch runs again and
    the first note, rolled back with it, is written once."""
    await _emit(async_engine, FIRST, SECOND, FIRST)
    inserts = 0

    def deadlock_once(_conn: Connection, _statement: str) -> None:
        nonlocal inserts
        inserts += 1
        if inserts == 2:
            raise psycopg.errors.DeadlockDetected("deadlock detected (injected)")

    before = _retries("deadlock")
    with _on_note_insert(async_engine, deadlock_once):
        assert await drain(async_engine, retry=FAST) == 3
    assert _retries("deadlock") == before + 1
    two_before_the_deadlock_then_all_three_again = 2 + 3
    assert inserts == two_before_the_deadlock_then_all_three_again
    async with AsyncSession(async_engine) as session:
        refs = list(await session.scalars(select(ActivityEntry.event_ref)))
    assert len(refs) == len(set(refs)) == 3


async def test_retries_run_out_and_raise(async_engine: AsyncEngine) -> None:
    await _emit(async_engine, FIRST)

    def always(_conn: Connection, _statement: str) -> None:
        raise psycopg.errors.SerializationFailure("could not serialize (injected)")

    with _on_note_insert(async_engine, always), pytest.raises(DBAPIError):
        await drain(async_engine, retry=RetryPolicy(attempts=3, base_seconds=0.001))
    async with AsyncSession(async_engine) as session:
        pending = await session.scalar(
            select(func.count())
            .select_from(OutboxEvent)
            .where(OutboxEvent.activity_processed_at.is_(None))
        )
    assert pending == 1


def _terminate(conn: Connection, _statement: str) -> None:
    """Kill the consumer's own backend, as a database restart or a network cut would."""
    driver = conn.connection.driver_connection
    assert isinstance(driver, psycopg.AsyncConnection)
    pid = driver.info.backend_pid
    url = conn.engine.url.set(drivername="postgresql").render_as_string(hide_password=False)
    with psycopg.connect(url, autocommit=True) as admin:
        admin.execute("SELECT pg_terminate_backend(%s)", (pid,))


async def test_consumer_keeps_running_after_a_lost_connection(
    async_engine: AsyncEngine,
) -> None:
    """The connection dies mid-batch, twice. With a single attempt per pass the pass
    fails; the loop logs it, backs off, keeps running and then writes the note once."""
    await _emit(async_engine, FIRST)
    kills = 0

    def kill_twice(conn: Connection, statement: str) -> None:
        nonlocal kills
        if kills < 2:
            kills += 1
            _terminate(conn, statement)

    consumer = Consumer(async_engine, retry=RetryPolicy(attempts=1))
    before = _failures("pass")
    with _on_note_insert(async_engine, kill_twice):
        task = asyncio.create_task(consumer.run_forever(interval_seconds=0.05))
        try:
            for _ in range(400):
                if await _note_count(async_engine) and consumer.failed_passes == 0:
                    break
                assert not task.done(), "the consumer exited"
                await asyncio.sleep(0.025)
            assert not task.done()
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
    assert kills == 2
    assert _failures("pass") == before + 2
    assert consumer.failed_passes == 0
    assert await _notes_per_event(async_engine) == {FIRST: 1}
    assert REGISTRY.get_sample_value("vibesoar_activity_consumer_pending_events") == 0


async def test_lost_connection_is_retried_within_the_pass(async_engine: AsyncEngine) -> None:
    await _emit(async_engine, FIRST, SECOND)
    kills = 0

    def kill_once(conn: Connection, statement: str) -> None:
        nonlocal kills
        if not kills:
            kills += 1
            _terminate(conn, statement)

    before = _retries("connection")
    with _on_note_insert(async_engine, kill_once):
        assert await drain(async_engine, retry=FAST) == 2
    assert _retries("connection") == before + 1
    assert await _notes_per_event(async_engine) == {FIRST: 1, SECOND: 1}


async def test_failing_event_is_held_back_never_skipped(async_engine: AsyncEngine) -> None:
    """A bad event (not transient) does not stall the others, stays pending, is logged
    by id and is tried again until it succeeds."""
    await _emit(async_engine, FIRST, SECOND)
    broken = True
    refusing: dict[str, str] = {"ticket": ""}

    def refuse_second(_conn: Connection, _statement: str) -> None:
        if broken and refusing["ticket"] == SECOND:
            raise psycopg.errors.CheckViolation("refused (injected)")

    def track(
        conn: Connection,
        cursor: object,
        statement: str,
        parameters: object,
        context: object,
        executemany: bool,
    ) -> None:
        if statement.startswith("INSERT INTO activity_entries") and isinstance(parameters, dict):
            refusing["ticket"] = str(parameters.get("ticket_id"))

    now = [1000.0]
    consumer = Consumer(async_engine, retry=FAST, clock=lambda: now[0])
    event.listen(async_engine.sync_engine, "before_cursor_execute", track)
    try:
        with _on_note_insert(async_engine, refuse_second):
            assert await consumer.drain() == 1
            held_back_not_retried_yet = 0
            assert await consumer.drain() == held_back_not_retried_yet
            [hold] = consumer.held.values()
            assert hold.attempts == 1
            broken = False
            now[0] += 3600
            assert await consumer.drain() == 1
    finally:
        event.remove(async_engine.sync_engine, "before_cursor_execute", track)
    assert consumer.held == {}
    assert await _notes_per_event(async_engine) == {FIRST: 1, SECOND: 1}


async def test_process_pending_raises_for_a_failing_event(async_engine: AsyncEngine) -> None:
    await _emit(async_engine, FIRST)

    def refuse(_conn: Connection, _statement: str) -> None:
        raise psycopg.errors.CheckViolation("refused (injected)")

    with _on_note_insert(async_engine, refuse):
        async with AsyncSession(async_engine) as session:
            with pytest.raises(EventFailedError) as raised:
                async with session.begin():
                    await process_pending(session)
    assert isinstance(raised.value.__cause__, DBAPIError)


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (psycopg.errors.DeadlockDetected("x"), "deadlock"),
        (psycopg.errors.SerializationFailure("x"), "serialization"),
        (psycopg.errors.LockNotAvailable("x"), "lock_timeout"),
        (psycopg.errors.AdminShutdown("x"), "connection"),
        (psycopg.errors.ConnectionFailure("x"), "connection"),
        (psycopg.OperationalError("the connection is closed"), "connection"),
        (psycopg.errors.CheckViolation("x"), None),
        (psycopg.errors.UniqueViolation("x"), None),
    ],
)
def test_transient_reasons(error: psycopg.Error, reason: str | None) -> None:
    wrapped = DBAPIError.instance("SELECT 1", {}, error, psycopg.Error)
    assert transient_reason(wrapped) == reason


def test_other_errors_are_not_transient() -> None:
    assert transient_reason(ValueError("x")) is None
    assert transient_reason(ConnectionResetError()) == "connection"


def test_backoff_is_jittered_and_capped() -> None:
    policy = RetryPolicy(base_seconds=0.1, cap_seconds=1.0)
    for attempt in range(1, 10):
        delay = policy.delay(attempt)
        ceiling = min(1.0, 0.1 * 2 ** (attempt - 1))
        assert ceiling / 2 <= delay <= ceiling
