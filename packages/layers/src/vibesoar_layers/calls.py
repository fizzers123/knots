"""The kernel call queue, ``kernel_calls`` (ND6, NB-013): how another process asks a
long-lived kernel something, and how the kernel's host answers.

The API never runs a kernel (ADR 0018 K4), and only one worker process holds a kernel's
lease (``kernel_leases``, NB-014). Everyone else goes through this table:

- **the client** (:class:`CallClient`): :meth:`CallClient.submit` inserts a ``pending``
  call (the id chosen here, named in ``vibesoar.kernel_call`` first, so a person's
  transaction may read back exactly that call), commits (``NOTIFY knots_kernel_calls,
  '<kernel id>'``) and waits up to its timeout for the one status update (``NOTIFY
  knots_kernel_answers, '<call id>'``). It polls as well, so a slow or lost notification
  costs that call at most one poll interval, never the answer. At the deadline it marks
  the call ``expired`` (when its scope may) and returns ``expired``; an answer is never
  delivered late, because the database refuses ``answered`` after the deadline
  (``kernel_calls_guard``);
- **the server** (:class:`CallServer`), run by the lease holder: :meth:`CallServer.claim`
  takes the pending calls of a kernel it holds, oldest first; :meth:`CallServer.answer`
  and :meth:`CallServer.fail` write the one status update. A call past its deadline is
  marked ``expired`` instead (``Delivery.LATE``); a lost lease refuses the update
  (``Delivery.LEASE_LOST``): that one call degrades and stays for the next holder or its
  expiry. :meth:`CallServer.serve` is the loop around them;
- :class:`Notifications` is one ``LISTEN`` connection per process and channel. While it is
  down, both sides keep working by polling.

Params are a JSON object of at most 16 KiB, answers at most 1 MiB with at most 64 cited
item ids, deadlines at most 10 minutes (migration 0027). Logs carry kernel ids, call ids,
operations, counts and codes, never params or answers. Nothing in today's runtime calls
this module (wave J1); NB-014 serves calls and NB-022 submits them from the API.
"""

import asyncio
import hashlib
import json
import re
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, replace
from datetime import timedelta
from enum import StrEnum
from typing import Final, Self
from uuid import UUID, uuid4

import psycopg
import structlog
from psycopg import sql
from psycopg.rows import TupleRow
from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import Classification
from vibesoar_layers.bronze import canonical

log = structlog.get_logger(__name__)

CALLS_CHANNEL: Final = "knots_kernel_calls"
"""Payload: the kernel id of a new call."""
ANSWERS_CHANNEL: Final = "knots_kernel_answers"
"""Payload: the id of a call whose status was set."""
CALL_SETTING: Final = "vibesoar.kernel_call"
MAX_WAIT: Final = timedelta(minutes=10)
MAX_PARAMS_BYTES: Final = 16 * 1024
MAX_ANSWER_BYTES: Final = 1024 * 1024
MAX_REFS: Final = 64
LEASE_TTL: Final = timedelta(seconds=15)
DEFAULT_POLL_SECONDS: Final = 0.2
DEFAULT_EXPIRE_EVERY_SECONDS: Final = 1.0
DEFAULT_RETENTION: Final = timedelta(hours=1)
"""How long final calls (and their answers) stay before :func:`purge_final` deletes them."""
CLAIM_LIMIT: Final = 8
SEEN_LIMIT: Final = 1024

KERNEL_ID: Final = re.compile(r"^(intake|requests|gold):[a-z][a-z0-9_/-]{1,130}$")
PROCESS: Final = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,127}$")
OPERATION: Final = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
ERROR_CODE: Final = re.compile(r"^[a-z][a-z0-9_]{1,39}$")
REF: Final = re.compile(r"^[\x21-\x7e]{1,200}$")

LOCK_NOT_AVAILABLE: Final = "55P03"
INSUFFICIENT_PRIVILEGE: Final = "42501"


class CallStatus(StrEnum):
    PENDING = "pending"
    ANSWERED = "answered"
    FAILED = "failed"
    EXPIRED = "expired"


class CallRefusal(StrEnum):
    """Why a call, an answer or a failure was refused before any statement ran."""

    KERNEL_ID_INVALID = "kernel_id_invalid"
    OPERATION_INVALID = "operation_invalid"
    PROCESS_INVALID = "process_invalid"
    TIMEOUT_OUT_OF_BOUNDS = "timeout_out_of_bounds"
    PARAMS_INVALID = "params_invalid"
    PARAMS_TOO_LARGE = "params_too_large"
    ANSWER_INVALID = "answer_invalid"
    ANSWER_TOO_LARGE = "answer_too_large"
    REFS_INVALID = "refs_invalid"
    ERROR_CODE_INVALID = "error_code_invalid"


class CallRefusedError(ValueError):
    def __init__(self, code: CallRefusal) -> None:
        self.code = code
        super().__init__(code.value)


CALL_MISSING: Final = "call_missing"
"""``CallResult.error_code`` when the call cannot be read back (deleted or not visible)."""
KERNEL_ERROR: Final = "kernel_error"
"""The failure a handler's unexpected exception writes."""


@dataclass(frozen=True)
class CallResult:
    """What the caller gets: the final status and, only when ``answered``, the answer."""

    call_id: UUID
    status: CallStatus
    answer: dict[str, JsonValue] | None = None
    refs: tuple[str, ...] = ()
    error_code: str | None = None


def _jsonb_bytes(value: Mapping[str, JsonValue]) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(", ", ": ")).encode("utf-8"))


JSONB_UNSAFE_NUL: Final = "\\u0000"
"""The escaped NUL canonical JSON may carry: a ``jsonb`` column cannot hold it."""


def _object(value: Mapping[str, JsonValue], limit: int, invalid: CallRefusal) -> str:
    """``value`` as canonical JSON for a ``jsonb`` object column bounded by ``limit``."""
    try:
        body = canonical(value).decode("utf-8")
    except (TypeError, ValueError):
        raise CallRefusedError(invalid) from None
    if JSONB_UNSAFE_NUL in body:
        raise CallRefusedError(invalid)
    if _jsonb_bytes(value) > limit:
        raise CallRefusedError(
            CallRefusal.PARAMS_TOO_LARGE
            if invalid is CallRefusal.PARAMS_INVALID
            else CallRefusal.ANSWER_TOO_LARGE
        )
    return body


def _seconds(timeout: float | timedelta) -> float:
    seconds = timeout.total_seconds() if isinstance(timeout, timedelta) else float(timeout)
    if not 0 < seconds <= MAX_WAIT.total_seconds():
        raise CallRefusedError(CallRefusal.TIMEOUT_OUT_OF_BOUNDS)
    return seconds


def _sqlstate(error: DBAPIError) -> str | None:
    state = getattr(error.orig, "sqlstate", None)
    return state if isinstance(state, str) else None


Connect = Callable[[], Awaitable[psycopg.AsyncConnection[TupleRow]]]


def listen_connect(engine: AsyncEngine) -> Connect:
    """Connections for :class:`Notifications` to the engine's database, outside its pool
    (a listener holds its connection for the life of the process)."""
    url = engine.url.set(drivername="postgresql").render_as_string(hide_password=False)

    async def connect() -> psycopg.AsyncConnection[TupleRow]:
        return await psycopg.AsyncConnection.connect(url, autocommit=True, connect_timeout=5)

    return connect


class Notifications:
    """One ``LISTEN`` connection for one channel, waking the waiters of a payload. It
    reconnects after a failure and then wakes every waiter, since notifications sent while
    it was down are lost: the waiters read the table again."""

    def __init__(self, connect: Connect, channel: str, *, retry_seconds: float = 1.0) -> None:
        if channel not in (CALLS_CHANNEL, ANSWERS_CHANNEL):
            msg = "a kernel call channel"
            raise ValueError(msg)
        self.channel = channel
        self._connect = connect
        self._retry = retry_seconds
        self._waiters: dict[str, set[asyncio.Event]] = {}
        self._connected = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    @property
    def connected(self) -> bool:
        return self._connected.is_set()

    async def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._run(), name=f"listen:{self.channel}")

    async def wait_connected(self, seconds: float) -> bool:
        with suppress(TimeoutError):
            await asyncio.wait_for(self._connected.wait(), seconds)
        return self.connected

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
        self._connected.clear()

    async def __aenter__(self) -> Self:
        await self.start()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.stop()

    @contextmanager
    def watch(self, key: str) -> Iterator[asyncio.Event]:
        """An event set whenever ``key`` is notified (or the listener reconnected)."""
        event = asyncio.Event()
        self._waiters.setdefault(key, set()).add(event)
        try:
            yield event
        finally:
            waiters = self._waiters.get(key)
            if waiters is not None:
                waiters.discard(event)
                if not waiters:
                    del self._waiters[key]

    def _wake(self, key: str) -> None:
        for event in self._waiters.get(key, ()):
            event.set()

    def _wake_all(self) -> None:
        for events in self._waiters.values():
            for event in events:
                event.set()

    async def _run(self) -> None:
        while True:
            try:
                connection = await self._connect()
                async with connection:
                    await connection.execute(
                        sql.SQL("LISTEN {}").format(sql.Identifier(self.channel))
                    )
                    self._connected.set()
                    self._wake_all()
                    async for note in connection.notifies():
                        self._wake(note.payload)
            except (psycopg.Error, OSError) as error:
                log.warning(
                    "kernel_calls.listener_down", channel=self.channel, error=type(error).__name__
                )
            finally:
                self._connected.clear()
            await asyncio.sleep(self._retry)


@contextmanager
def _watch(notifications: Notifications | None, key: str) -> Iterator[asyncio.Event]:
    if notifications is None:
        yield asyncio.Event()
        return
    with notifications.watch(key) as event:
        yield event


Scope = Callable[[AsyncSession], Awaitable[None]]
"""Scopes one transaction of the caller (a person's row security); ``None`` when the
sessions scope themselves (``system_sessions``)."""

SET_CALL_SQL: Final = text(f"SELECT set_config('{CALL_SETTING}', :id, true)")
INSERT_SQL: Final = text(
    "INSERT INTO kernel_calls (id, kernel_id, operation, params, params_sha256, "
    "classification, submitted_by, deadline_at) VALUES (CAST(:id AS uuid), :kernel_id, "
    ":operation, CAST(:params AS jsonb), :params_sha256, :classification, :submitted_by, "
    "now() + make_interval(secs => CAST(:timeout AS double precision)))"
)
"""No ``RETURNING``: a person's transaction sees only the call it named."""
READ_SQL: Final = text(
    "SELECT status, answer, answer_refs, error_code FROM kernel_calls WHERE id = CAST(:id AS uuid)"
)
EXPIRE_ONE_SQL: Final = text(
    "UPDATE kernel_calls SET status = 'expired', answered_at = now() "
    "WHERE id = CAST(:id AS uuid) AND status = 'pending' AND deadline_at < now() RETURNING id"
)
"""In a person's scope no row is visible to an update, so this is a no-op there."""


class CallClient:
    """Submits calls and waits for their answer. One per process (cheap to share)."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        *,
        process: str,
        answers: Notifications | None = None,
        poll_seconds: float = DEFAULT_POLL_SECONDS,
    ) -> None:
        if not PROCESS.match(process):
            raise CallRefusedError(CallRefusal.PROCESS_INVALID)
        if answers is not None and answers.channel != ANSWERS_CHANNEL:
            msg = "the client listens for answers"
            raise ValueError(msg)
        self.process = process
        self._sessions = sessions
        self._answers = answers
        self._poll = poll_seconds

    async def submit(
        self,
        kernel_id: str,
        operation: str,
        params: Mapping[str, JsonValue],
        timeout: float | timedelta,  # noqa: ASYNC109 - the call's deadline, stored in the row
        *,
        classification: Classification = Classification.INTERNAL,
        scope: Scope | None = None,
    ) -> CallResult:
        """Submit one call and wait up to ``timeout`` for its status.

        ``classification`` bounds who may read the call and its answer back: at most the
        caller's clearance (the database refuses more). Database errors propagate: the
        caller degrades its own section (NFR-12)."""
        if not KERNEL_ID.match(kernel_id):
            raise CallRefusedError(CallRefusal.KERNEL_ID_INVALID)
        if not OPERATION.match(operation):
            raise CallRefusedError(CallRefusal.OPERATION_INVALID)
        seconds = _seconds(timeout)
        body = _object(params, MAX_PARAMS_BYTES, CallRefusal.PARAMS_INVALID)
        call_id = uuid4()
        with _watch(self._answers, str(call_id)) as answered:
            async with self._sessions() as session, session.begin():
                await self._begin(session, scope, call_id)
                await session.execute(
                    INSERT_SQL,
                    {
                        "id": str(call_id),
                        "kernel_id": kernel_id,
                        "operation": operation,
                        "params": body,
                        "params_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
                        "classification": classification.value,
                        "submitted_by": self.process,
                        "timeout": seconds,
                    },
                )
            loop = asyncio.get_running_loop()
            deadline = loop.time() + seconds
            while (remaining := deadline - loop.time()) > 0:
                with suppress(TimeoutError):
                    await asyncio.wait_for(answered.wait(), min(self._poll, remaining))
                answered.clear()
                result = await self._read(call_id, scope)
                if result.status is not CallStatus.PENDING:
                    return result
            return await self._expire(call_id, scope)

    async def _begin(self, session: AsyncSession, scope: Scope | None, call_id: UUID) -> None:
        if scope is not None:
            await scope(session)
        await session.execute(SET_CALL_SQL, {"id": str(call_id)})

    async def _read(self, call_id: UUID, scope: Scope | None) -> CallResult:
        async with self._sessions() as session, session.begin():
            await self._begin(session, scope, call_id)
            row = (await session.execute(READ_SQL, {"id": str(call_id)})).one_or_none()
        if row is None:
            return CallResult(call_id=call_id, status=CallStatus.FAILED, error_code=CALL_MISSING)
        status, answer, refs, error_code = row
        result = CallResult(
            call_id=call_id,
            status=CallStatus(status),
            error_code=error_code if isinstance(error_code, str) else None,
        )
        if result.status is CallStatus.ANSWERED:
            return replace(
                result,
                answer=answer if isinstance(answer, dict) else {},
                refs=tuple(r for r in refs if isinstance(r, str)) if isinstance(refs, list) else (),
            )
        return result

    async def _expire(self, call_id: UUID, scope: Scope | None) -> CallResult:
        """The deadline passed: mark the call expired where this scope may, then read the
        status once more. An answer the server committed in time is delivered; a call
        still pending is reported ``expired`` and its answer, refused by the database
        from now on, never comes."""
        async with self._sessions() as session, session.begin():
            await self._begin(session, scope, call_id)
            await session.execute(EXPIRE_ONE_SQL, {"id": str(call_id)})
        result = await self._read(call_id, scope)
        if result.status is CallStatus.PENDING:
            return replace(result, status=CallStatus.EXPIRED)
        return result


@dataclass(frozen=True)
class PendingCall:
    """A claimed call. ``deadline`` is on the event loop's clock (``loop.time()``), taken
    from the database's remaining time, so clock skew between hosts does not matter."""

    id: UUID
    kernel_id: str
    operation: str
    params: dict[str, JsonValue]
    classification: Classification
    submitted_by: str
    deadline: float

    def remaining(self) -> float:
        return self.deadline - asyncio.get_running_loop().time()


@dataclass(frozen=True)
class Answer:
    """A handler's answer: a JSON object and the sealed item ids it cites (ND8)."""

    answer: Mapping[str, JsonValue]
    refs: Sequence[str] = ()


class Delivery(StrEnum):
    """What became of an answer or a failure."""

    DELIVERED = "delivered"
    LATE = "late"
    """The deadline had passed: the call is ``expired`` now, the answer was dropped."""
    FINAL = "final"
    """Someone set the status first (expired by its caller, or answered before)."""
    LEASE_LOST = "lease_lost"
    """This process no longer holds the kernel's lease: nothing was written."""


class LeaseLostError(Exception):
    def __init__(self, kernel_id: str) -> None:
        self.kernel_id = kernel_id
        super().__init__(f"the lease of {kernel_id} is not held")


class CallFailedError(Exception):
    """Raised by a handler to fail a call with a code (``^[a-z][a-z0-9_]{1,39}$``)."""

    def __init__(self, code: str) -> None:
        if not ERROR_CODE.match(code):
            raise CallRefusedError(CallRefusal.ERROR_CODE_INVALID)
        self.code = code
        super().__init__(code)


Handler = Callable[[PendingCall], Awaitable[Answer]]

LEASE_HELD_SQL: Final = text(
    "SELECT 1 FROM kernel_leases WHERE kernel_id = :kernel_id AND holder = :holder "
    "AND heartbeat_at > now() - make_interval(secs => :ttl)"
)
CLAIM_SQL: Final = text(
    "SELECT id, operation, params, classification, submitted_by, "
    "EXTRACT(EPOCH FROM deadline_at - now()) FROM kernel_calls "
    "WHERE kernel_id = :kernel_id AND status = 'pending' AND deadline_at > now() "
    "ORDER BY submitted_at, id LIMIT :limit"
)
FINISH_SQL: Final = text(
    "UPDATE kernel_calls SET status = :status, answered_by = :holder, answered_at = now(), "
    "answer = CAST(:answer AS jsonb), answer_refs = CAST(:refs AS jsonb), "
    "error_code = :error_code "
    "WHERE id = CAST(:id AS uuid) AND kernel_id = :kernel_id AND status = 'pending' "
    "AND now() <= deadline_at RETURNING id"
)
EXPIRE_DUE_SQL: Final = text(
    "UPDATE kernel_calls SET status = 'expired', answered_at = now() WHERE id IN ("
    "SELECT id FROM kernel_calls WHERE status = 'pending' AND deadline_at < now() "
    "AND (CAST(:kernel_id AS text) IS NULL OR kernel_id = :kernel_id) "
    "ORDER BY deadline_at LIMIT :limit FOR UPDATE SKIP LOCKED) "
    "AND status = 'pending' RETURNING id"
)
PURGE_SQL: Final = text(
    "DELETE FROM kernel_calls WHERE status <> 'pending' "
    "AND submitted_at < now() - make_interval(secs => :age) RETURNING id"
)


async def expire_overdue(
    session: AsyncSession, *, kernel_id: str | None = None, limit: int = 1000
) -> int:
    """Mark pending calls past their deadline ``expired`` (system scope); how many."""
    result = await session.execute(EXPIRE_DUE_SQL, {"kernel_id": kernel_id, "limit": limit})
    return len(result.all())


async def purge_final(session: AsyncSession, *, older_than: timedelta = DEFAULT_RETENTION) -> int:
    """Delete final calls submitted before ``older_than`` (the queue's retention: answers
    may hold record values, so they do not stay). Pending calls are never deleted."""
    result = await session.execute(PURGE_SQL, {"age": older_than.total_seconds()})
    return len(result.all())


class CallServer:
    """Serves the calls of the kernels this process holds the lease of (NB-014).
    ``sessions`` must be in system scope (``vibesoar_db.rls.system_sessions``)."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        *,
        holder: str,
        calls: Notifications | None = None,
        poll_seconds: float = DEFAULT_POLL_SECONDS,
        expire_every_seconds: float = DEFAULT_EXPIRE_EVERY_SECONDS,
    ) -> None:
        if not PROCESS.match(holder):
            raise CallRefusedError(CallRefusal.PROCESS_INVALID)
        if calls is not None and calls.channel != CALLS_CHANNEL:
            msg = "the server listens for calls"
            raise ValueError(msg)
        self.holder = holder
        self._sessions = sessions
        self._calls = calls
        self._poll = poll_seconds
        self._expire_every = expire_every_seconds

    async def claim(self, kernel_id: str, *, limit: int = CLAIM_LIMIT) -> list[PendingCall]:
        """The oldest pending calls of ``kernel_id`` before their deadline;
        ``LeaseLostError`` when this process does not hold its lease."""
        if not KERNEL_ID.match(kernel_id):
            raise CallRefusedError(CallRefusal.KERNEL_ID_INVALID)
        async with self._sessions() as session, session.begin():
            held = await session.execute(
                LEASE_HELD_SQL,
                {
                    "kernel_id": kernel_id,
                    "holder": self.holder,
                    "ttl": LEASE_TTL.total_seconds(),
                },
            )
            if held.one_or_none() is None:
                raise LeaseLostError(kernel_id)
            rows = (
                await session.execute(CLAIM_SQL, {"kernel_id": kernel_id, "limit": limit})
            ).all()
        now = asyncio.get_running_loop().time()
        claimed: list[PendingCall] = []
        for call_id, operation, params, classification, submitted_by, remaining in rows:
            claimed.append(
                PendingCall(
                    id=call_id,
                    kernel_id=kernel_id,
                    operation=operation,
                    params=params if isinstance(params, dict) else {},
                    classification=Classification(classification),
                    submitted_by=submitted_by,
                    deadline=now + float(remaining),
                )
            )
        return claimed

    async def answer(self, call: PendingCall, answer: Answer) -> Delivery:
        """Write ``answer`` as the call's one status update. ``CallRefusedError`` for an
        answer the table cannot hold (nothing written: fail the call instead)."""
        body = _object(answer.answer, MAX_ANSWER_BYTES, CallRefusal.ANSWER_INVALID)
        refs = list(answer.refs)
        if len(refs) > MAX_REFS or not all(isinstance(r, str) and REF.match(r) for r in refs):
            raise CallRefusedError(CallRefusal.REFS_INVALID)
        return await self._finish(call, CallStatus.ANSWERED, body, json.dumps(refs), None)

    async def fail(self, call: PendingCall, code: str) -> Delivery:
        if not ERROR_CODE.match(code):
            raise CallRefusedError(CallRefusal.ERROR_CODE_INVALID)
        return await self._finish(call, CallStatus.FAILED, None, "[]", code)

    async def _finish(
        self,
        call: PendingCall,
        status: CallStatus,
        answer: str | None,
        refs: str,
        error_code: str | None,
    ) -> Delivery:
        """Write the outcome. A call no longer pending before its deadline is expired if it
        is still pending."""
        try:
            async with self._sessions() as session, session.begin():
                written = await session.execute(
                    FINISH_SQL,
                    {
                        "status": status.value,
                        "holder": self.holder,
                        "answer": answer,
                        "refs": refs,
                        "error_code": error_code,
                        "id": str(call.id),
                        "kernel_id": call.kernel_id,
                    },
                )
                if written.one_or_none() is not None:
                    return Delivery.DELIVERED
                expired = await session.execute(EXPIRE_ONE_SQL, {"id": str(call.id)})
                delivery = Delivery.LATE if expired.one_or_none() is not None else Delivery.FINAL
        except DBAPIError as error:
            if _sqlstate(error) == INSUFFICIENT_PRIVILEGE:
                log.warning(
                    "kernel_calls.lease_lost", kernel_id=call.kernel_id, call_id=str(call.id)
                )
                return Delivery.LEASE_LOST
            raise
        log.info(
            "kernel_calls.not_delivered",
            kernel_id=call.kernel_id,
            call_id=str(call.id),
            delivery=delivery.value,
        )
        return delivery

    async def expire_overdue(self, kernel_id: str | None = None) -> int:
        async with self._sessions() as session, session.begin():
            return await expire_overdue(session, kernel_id=kernel_id)

    async def handle(self, call: PendingCall, handler: Handler) -> Delivery:
        """Run ``handler`` for ``call`` until its deadline (then it is cancelled: the host
        treats that as a failed tick) and write the outcome. Any handler error fails only
        its call."""
        try:
            async with asyncio.timeout(max(call.remaining(), 0)):
                answer = await handler(call)
        except TimeoutError:
            async with self._sessions() as session, session.begin():
                expired = await session.execute(EXPIRE_ONE_SQL, {"id": str(call.id)})
                gone = expired.one_or_none() is not None
            log.info("kernel_calls.timed_out", kernel_id=call.kernel_id, call_id=str(call.id))
            return Delivery.LATE if gone else Delivery.FINAL
        except CallFailedError as error:
            return await self.fail(call, error.code)
        except Exception as error:
            log.warning(
                "kernel_calls.handler_failed",
                kernel_id=call.kernel_id,
                call_id=str(call.id),
                error=type(error).__name__,
            )
            return await self.fail(call, KERNEL_ERROR)
        try:
            return await self.answer(call, answer)
        except CallRefusedError as error:
            return await self.fail(call, error.code.value)

    async def serve(self, kernel_id: str, handler: Handler, *, stop: asyncio.Event) -> None:
        """Serve ``kernel_id``'s calls one at a time until ``stop`` is set. Raises
        ``LeaseLostError`` once the lease is not held (the host stops the kernel). A
        database error costs one poll interval, never the loop. When a status update fails,
        the call stays pending until it expires (it is not served twice here) and the loop
        goes on."""
        loop = asyncio.get_running_loop()
        seen: OrderedDict[UUID, None] = OrderedDict()
        next_sweep = 0.0
        with _watch(self._calls, kernel_id) as woken:
            while not stop.is_set():
                woken.clear()
                try:
                    if loop.time() >= next_sweep:
                        await self.expire_overdue(kernel_id)
                        next_sweep = loop.time() + self._expire_every
                    calls = [c for c in await self.claim(kernel_id) if c.id not in seen]
                except (DBAPIError, OSError) as error:
                    log.warning(
                        "kernel_calls.claim_failed", kernel_id=kernel_id, error=type(error).__name__
                    )
                    calls = []
                for call in calls:
                    if stop.is_set():
                        return
                    seen[call.id] = None
                    while len(seen) > SEEN_LIMIT:
                        seen.popitem(last=False)
                    try:
                        delivery = await self.handle(call, handler)
                    except (DBAPIError, OSError) as error:
                        log.warning(
                            "kernel_calls.answer_failed",
                            kernel_id=kernel_id,
                            call_id=str(call.id),
                            error=type(error).__name__,
                        )
                        continue
                    if delivery is Delivery.LEASE_LOST:
                        raise LeaseLostError(kernel_id)
                if not calls:
                    await _first(woken, stop, self._poll)


async def _first(woken: asyncio.Event, stop: asyncio.Event, seconds: float) -> None:
    """Wait until a call is notified, ``stop`` is set or ``seconds`` passed."""
    waits = [asyncio.ensure_future(woken.wait()), asyncio.ensure_future(stop.wait())]
    try:
        await asyncio.wait(waits, timeout=seconds, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for wait in waits:
            wait.cancel()
