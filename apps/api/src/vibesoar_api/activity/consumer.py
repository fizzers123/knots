"""Outbox consumer: one activity entry per domain event.

- Comment events: the comment is the activity entry already. The consumer links it to the
  event (``event_ref``) and writes nothing else.
- Every other event about a ticket becomes a system note with a sentence (``notes.py``).
- Events about no ticket are only marked as processed.

Under row level security (migration 0004) the consumer scopes its transaction to
``vibesoar.max_classification = 'cid'``; it is the only writer that does.

Safe to run in several processes: rows are claimed with ``FOR UPDATE SKIP LOCKED`` and
marked in the same transaction, and a note is never written twice for one event (the
``event_ref`` check), so a retried batch yields exactly one entry per event.

Lock order (the deadlock of the operator run): a note's insert takes ``FOR KEY SHARE`` on
its ticket (and its actor) through the foreign keys, and the batch keeps those locks until
it commits. Ticket mutations lock tickets ``FOR UPDATE``, sometimes two of them. So the
consumer only ever *waits* for a ticket while it holds no other ticket: the first event of
a batch takes its ticket lock first and may wait (``lock_timeout`` ``LONG_LOCK_TIMEOUT``);
every later event runs under ``SHORT_LOCK_TIMEOUT`` in a savepoint, and when its ticket is
busy the batch ends there, commits what it has (which releases its locks) and the next
batch starts with that event. Deadlocks, serialization failures and lost connections that
still happen are retried with jittered backoff (``resilience.py``).
"""

import asyncio
import re
import time
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

import structlog
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from vibesoar_api.activity import metrics
from vibesoar_api.activity.notes import (
    SYSTEM_NAME,
    NotePayload,
    parse_payload,
    sentence,
    short_name,
)
from vibesoar_api.activity.resilience import (
    LOCK_NOT_AVAILABLE,
    RetryPolicy,
    sqlstate,
    transient_reason,
)
from vibesoar_api.activity.rls import scope_to_system_writer
from vibesoar_api.activity.service import COMMENT_CREATED, effective_classification
from vibesoar_contracts.enums import ActivityKind, Classification
from vibesoar_contracts.ids import TICKET_ID_PATTERN
from vibesoar_db.models import ActivityEntry, OutboxEvent, Ticket, User

log = structlog.get_logger("vibesoar.activity")
_TICKET_ID_RE = re.compile(TICKET_ID_PATTERN)

LONG_LOCK_TIMEOUT = "15s"
"""How long the first event of a batch waits for its ticket (it holds no other ticket)."""
SHORT_LOCK_TIMEOUT = "200ms"
"""How long a later event waits before the batch ends early; well below PostgreSQL's
``deadlock_timeout`` (1 s), so the consumer gives way before a deadlock is even checked."""
DEFAULT_RETRY = RetryPolicy()
MAX_PASS_BACKOFF_SECONDS = 30.0
MAX_HOLD_SECONDS = 300.0
"""A failed event is tried again after 2, 4, 8 ... seconds, at most every five minutes."""


@dataclass(frozen=True)
class Failure:
    """An event that could not be turned into activity. It stays pending."""

    outbox_id: int
    event_id: UUID
    error: BaseException


@dataclass
class Batch:
    """What one batch did: ``claimed`` rows, ``done`` (marked), ``failed`` (kept pending)
    and whether it ended early at a busy ticket (``deferred``)."""

    claimed: list[int] = field(default_factory=list)
    done: list[int] = field(default_factory=list)
    failed: list[Failure] = field(default_factory=list)
    deferred: bool = False


class EventFailedError(Exception):
    """An outbox event failed for a reason that is not transient (the cause is chained)."""

    def __init__(self, failure: Failure) -> None:
        super().__init__(f"outbox event {failure.outbox_id} failed: {type(failure.error).__name__}")
        self.failure = failure


def _ticket_id(event: OutboxEvent, payload: NotePayload) -> str | None:
    if event.aggregate_type == "ticket" and _TICKET_ID_RE.match(event.aggregate_id):
        return event.aggregate_id
    return payload.ticket_id


async def _link_comment(session: AsyncSession, event: OutboxEvent) -> None:
    if event.event_type != COMMENT_CREATED:
        return
    raw = event.payload.get("entryId")
    try:
        entry_id = UUID(str(raw))
    except ValueError:
        return
    entry = await session.get(ActivityEntry, entry_id)
    if entry is not None and entry.event_ref is None:
        entry.event_ref = str(event.event_id)


async def _names(session: AsyncSession, user_ids: set[str]) -> dict[str, str]:
    if not user_ids:
        return {}
    rows = await session.execute(select(User.id, User.display_name).where(User.id.in_(user_ids)))
    return {user_id: short_name(name) for user_id, name in rows}


async def _lock_ticket(session: AsyncSession, ticket_id: str) -> tuple[str, Classification] | None:
    """``FOR KEY SHARE`` on the ticket, before anything else of the event: the same lock
    the note's foreign key check takes, but first, so the consumer never waits for the
    ticket while it holds the actor (ticket mutations lock the ticket, then users)."""
    row = (
        await session.execute(
            select(Ticket.id, Ticket.classification)
            .where(Ticket.id == ticket_id)
            .with_for_update(read=True, key_share=True)
        )
    ).first()
    return None if row is None else (row.id, row.classification)


async def _write_note(session: AsyncSession, event: OutboxEvent) -> None:
    payload = parse_payload(event.payload)
    ticket_id = _ticket_id(event, payload)
    if ticket_id is None:
        return
    ticket = await _lock_ticket(session, ticket_id)
    if ticket is None:
        log.warning("activity.note_skipped_unknown_ticket", outbox_id=event.id)
        return
    locked_id, classification = ticket
    event_ref = str(event.event_id)
    already = await session.scalar(
        select(func.count()).select_from(ActivityEntry).where(ActivityEntry.event_ref == event_ref)
    )
    if already:
        return

    names = await _names(
        session, {u for u in (event.actor_id, payload.assignee_id) if u is not None}
    )
    actor_known = event.actor_id is not None and event.actor_id in names
    actor = SYSTEM_NAME if event.actor_id is None else names.get(event.actor_id, event.actor_id)

    session.add(
        ActivityEntry(
            ticket_id=locked_id,
            kind=ActivityKind.SYSTEM,
            actor_id=event.actor_id if actor_known else None,
            via=payload.via,
            text_md=sentence(event.event_type, actor, payload, lambda u: names.get(u, u)),
            entity_ref=payload.entity_ref,
            event_ref=event_ref,
            classification=effective_classification(
                classification, contains_cid=payload.contains_cid
            ),
            contains_cid=payload.contains_cid,
            created_at=event.occurred_at,
        )
    )


async def _handle(session: AsyncSession, event: OutboxEvent) -> None:
    if event.event_type.startswith("comment."):
        await _link_comment(session, event)
    else:
        await _write_note(session, event)
    await session.flush()


async def _set_lock_timeout(session: AsyncSession, value: str) -> None:
    await session.execute(select(func.set_config("lock_timeout", value, True)))


async def _process(
    session: AsyncSession, batch: Batch, *, limit: int, exclude: Collection[int]
) -> None:
    """Claim and handle up to ``limit`` events in one transaction.

    An event that cannot get its ticket lock while the batch already holds tickets is
    deferred: the next batch starts with it. A transient error is raised again, so the
    whole batch runs again.
    """
    await scope_to_system_writer(session)
    previous = await session.scalar(select(func.current_setting("lock_timeout")))
    claim = (
        select(OutboxEvent)
        .where(OutboxEvent.activity_processed_at.is_(None))
        .order_by(OutboxEvent.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    if exclude:
        claim = claim.where(OutboxEvent.id.not_in(list(exclude)))
    events = list(await session.scalars(claim))
    batch.claimed.extend(e.id for e in events)
    for event in events:
        holds_tickets = bool(batch.done)
        await _set_lock_timeout(session, SHORT_LOCK_TIMEOUT if holds_tickets else LONG_LOCK_TIMEOUT)
        try:
            async with session.begin_nested():
                await _handle(session, event)
        except Exception as error:
            if holds_tickets and sqlstate(error) == LOCK_NOT_AVAILABLE:
                batch.deferred = True
                break
            if transient_reason(error) is not None:
                raise
            batch.failed.append(Failure(event.id, event.event_id, error))
            continue
        batch.done.append(event.id)
    if batch.done:
        await session.execute(
            update(OutboxEvent)
            .where(OutboxEvent.id.in_(batch.done))
            .values(activity_processed_at=func.now())
        )
    await _set_lock_timeout(session, str(previous or "0"))
    await session.flush()


async def process_batch(
    session: AsyncSession, *, limit: int = 100, exclude: Collection[int] = ()
) -> Batch:
    """Turn up to ``limit`` unprocessed events (other than ``exclude``) into activity in
    the caller's transaction, and say what happened. An event that fails for a reason
    that is not transient is rolled back to its savepoint and left pending; a transient
    error is raised, so the caller runs the whole batch again."""
    batch = Batch()
    await _process(session, batch, limit=limit, exclude=exclude)
    return batch


async def process_pending(session: AsyncSession, *, limit: int = 100) -> int:
    """Turn up to ``limit`` unprocessed events into activity. Returns how many it marked.

    Run it in its own transaction: it scopes that transaction to the system writer
    (``vibesoar.max_classification = 'cid'``) so notes on CID tickets pass row level security.
    Raises ``EventFailedError`` when an event cannot be processed.
    """
    batch = await process_batch(session, limit=limit)
    if batch.failed:
        failure = batch.failed[0]
        raise EventFailedError(failure) from failure.error
    return len(batch.done)


async def run_batch(
    engine: AsyncEngine,
    *,
    limit: int = 100,
    exclude: Collection[int] = (),
    retry: RetryPolicy = DEFAULT_RETRY,
) -> Batch:
    """One batch in its own transaction, run again after a transient error (deadlock,
    serialization failure, lock timeout, lost connection) with jittered backoff. Raises
    the last error when ``retry.attempts`` are used up."""
    attempt = 0
    while True:
        attempt += 1
        batch = Batch()
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session, session.begin():
                await _process(session, batch, limit=limit, exclude=exclude)
        except Exception as error:
            reason = transient_reason(error)
            if reason is None or attempt >= retry.attempts:
                raise
            metrics.RETRIES.labels(reason=reason).inc()
            log.warning(
                "activity.consumer_retry",
                reason=reason,
                attempt=attempt,
                outbox_ids=batch.claimed,
                error=type(error).__name__,
            )
            await asyncio.sleep(retry.delay(attempt))
            continue
        return batch


async def _drain(
    engine: AsyncEngine,
    *,
    batch_size: int,
    retry: RetryPolicy,
    exclude: Callable[[], Collection[int]],
    on_failed: Callable[[list[Failure]], None],
    on_done: Callable[[list[int]], None] = lambda _: None,
) -> int:
    total = 0
    while True:
        batch = await run_batch(engine, limit=batch_size, exclude=exclude(), retry=retry)
        total += len(batch.done)
        on_done(batch.done)
        if batch.failed:
            on_failed(batch.failed)
        if not batch.deferred and len(batch.claimed) < batch_size:
            return total


def _raise_first(failures: list[Failure]) -> None:
    raise EventFailedError(failures[0]) from failures[0].error


async def drain(
    engine: AsyncEngine, *, batch: int = 100, retry: RetryPolicy = DEFAULT_RETRY
) -> int:
    """Process until the outbox has no pending events. One transaction per batch, each
    retried after transient errors. Raises ``EventFailedError`` for an event that fails
    otherwise (the batches before it are committed)."""
    return await _drain(
        engine, batch_size=batch, retry=retry, exclude=lambda: (), on_failed=_raise_first
    )


@dataclass
class _Hold:
    attempts: int
    due: float


class Consumer:
    """The long-running consumer: never exits on a database error and never skips an event.

    A failed event is held back with growing backoff (and logged by id), so it does not
    stall the others, and is tried again until it succeeds. A pass that fails even after
    its retries (database down) is logged and the loop carries on with backoff. Lag and
    pending events are measured after every pass.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        batch: int = 100,
        retry: RetryPolicy = DEFAULT_RETRY,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.engine = engine
        self.batch = batch
        self.retry = retry
        self.clock = clock
        self.held: dict[int, _Hold] = {}
        self.failed_passes = 0

    def _excluded(self) -> set[int]:
        now = self.clock()
        return {outbox_id for outbox_id, hold in self.held.items() if hold.due > now}

    def _hold(self, failures: list[Failure]) -> None:
        for failure in failures:
            hold = self.held.get(failure.outbox_id, _Hold(attempts=0, due=0.0))
            hold.attempts += 1
            delay = min(MAX_HOLD_SECONDS, 2.0 ** min(hold.attempts, 16))
            hold.due = self.clock() + delay
            self.held[failure.outbox_id] = hold
            metrics.FAILURES.labels(kind="event").inc()
            log.error(
                "activity.event_failed",
                outbox_id=failure.outbox_id,
                event_id=str(failure.event_id),
                attempts=hold.attempts,
                retry_in_seconds=round(delay, 1),
                error=type(failure.error).__name__,
            )
        metrics.HELD.set(len(self.held))

    def _release(self, done: Iterable[int]) -> None:
        for outbox_id in done:
            self.held.pop(outbox_id, None)
        metrics.HELD.set(len(self.held))

    async def drain(self) -> int:
        """One pass: process until nothing is pending except held events."""
        return await _drain(
            self.engine,
            batch_size=self.batch,
            retry=self.retry,
            exclude=self._excluded,
            on_failed=self._hold,
            on_done=self._release,
        )

    async def measure_lag(self) -> None:
        async with AsyncSession(self.engine) as session, session.begin():
            await scope_to_system_writer(session)
            row = (
                await session.execute(
                    select(func.count(), func.min(OutboxEvent.occurred_at), func.now()).where(
                        OutboxEvent.activity_processed_at.is_(None)
                    )
                )
            ).one()
        pending, oldest, now = row
        metrics.PENDING.set(int(pending))
        lag = (now - oldest).total_seconds() if isinstance(oldest, datetime) else 0.0
        metrics.LAG.set(max(lag, 0.0))

    async def run_once(self) -> bool:
        """One pass and a lag measurement. ``False`` when the pass failed (logged)."""
        try:
            await self.drain()
            await self.measure_lag()
        except Exception as error:
            self.failed_passes += 1
            metrics.FAILURES.labels(kind="pass").inc()
            log.error(
                "activity.consumer_pass_failed",
                failed_passes=self.failed_passes,
                reason=transient_reason(error) or "error",
                error=type(error).__name__,
            )
            return False
        if self.failed_passes:
            log.info("activity.consumer_recovered", failed_passes=self.failed_passes)
        self.failed_passes = 0
        return True

    async def run_forever(self, *, interval_seconds: float = 1.0) -> None:
        while True:
            if await self.run_once():
                await asyncio.sleep(interval_seconds)
            else:
                backoff = RetryPolicy(base_seconds=1.0, cap_seconds=MAX_PASS_BACKOFF_SECONDS)
                await asyncio.sleep(backoff.delay(self.failed_passes))


async def run_forever(engine: AsyncEngine, *, interval_seconds: float = 1.0) -> None:
    await Consumer(engine).run_forever(interval_seconds=interval_seconds)
