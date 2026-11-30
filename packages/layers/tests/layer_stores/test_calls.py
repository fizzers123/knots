"""The kernel call queue (ND6, NB-013) as ``app_rw`` under row level security: the client
in system scope (a worker) and in a person's scope (the API), the server as the lease's
holder, with and without notifications."""

import asyncio
import secrets
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import timedelta
from typing import Final
from uuid import UUID

import psycopg
import pytest
from psycopg.rows import TupleRow
from pydantic import JsonValue
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from vibesoar_contracts.enums import Classification
from vibesoar_layers.calls import (
    ANSWERS_CHANNEL,
    CALLS_CHANNEL,
    KERNEL_ERROR,
    Answer,
    CallClient,
    CallFailedError,
    CallRefusal,
    CallRefusedError,
    CallServer,
    CallStatus,
    Delivery,
    LeaseLostError,
    Notifications,
    PendingCall,
    expire_overdue,
    listen_connect,
    purge_final,
)

from .conftest import Sessions, person_scope

HOLDER: Final = "worker:knots-worker-1:7"
PARAMS: Final[dict[str, JsonValue]] = {"userId": "user:marker.person@corp.example", "top": 5}


def kernel() -> str:
    return f"requests:src-{secrets.token_hex(4)}"


async def hold(system: Sessions, kernel_id: str, holder: str = HOLDER) -> None:
    async with system() as session, session.begin():
        await session.execute(
            text("INSERT INTO kernel_leases (kernel_id, holder) VALUES (:k, :h)"),
            {"k": kernel_id, "h": holder},
        )


async def release(system: Sessions, kernel_id: str) -> None:
    async with system() as session, session.begin():
        await session.execute(
            text("DELETE FROM kernel_leases WHERE kernel_id = :k"), {"k": kernel_id}
        )


async def row(owner: Sessions, call_id: UUID) -> tuple[str, object, str | None]:
    async with owner() as session:
        found = (
            await session.execute(
                text("SELECT status, answer, error_code FROM kernel_calls WHERE id = :id"),
                {"id": call_id},
            )
        ).one()
    return found[0], found[1], found[2]


async def echo(call: PendingCall) -> Answer:
    return Answer(answer={"operation": call.operation, "params": call.params}, refs=["sha256:ab"])


@pytest.fixture
async def listeners(engine: AsyncEngine) -> AsyncIterator[tuple[Notifications, Notifications]]:
    connect = listen_connect(engine)
    async with (
        Notifications(connect, CALLS_CHANNEL) as calls,
        Notifications(connect, ANSWERS_CHANNEL) as answers,
    ):
        assert await calls.wait_connected(5)
        assert await answers.wait_connected(5)
        yield calls, answers


class Serving:
    """A server task for one kernel."""

    def __init__(
        self,
        server: CallServer,
        kernel_id: str,
        handler: Callable[[PendingCall], Awaitable[Answer]],
    ) -> None:
        self.stop = asyncio.Event()
        self.task = asyncio.create_task(server.serve(kernel_id, handler, stop=self.stop))

    async def close(self) -> None:
        self.stop.set()
        await asyncio.wait_for(self.task, 5)


async def test_a_call_round_trip_through_notifications(
    system: Sessions, listeners: tuple[Notifications, Notifications], owner: Sessions
) -> None:
    """The poll interval is 30 s, so a round trip under a second was carried by the
    notifications."""
    calls, answers = listeners
    kernel_id = kernel()
    await hold(system, kernel_id)
    server = CallServer(system, holder=HOLDER, calls=calls, poll_seconds=30)
    client = CallClient(system, process="worker:knots-worker-2:9", answers=answers, poll_seconds=30)
    serving = Serving(server, kernel_id, echo)
    try:
        loop = asyncio.get_running_loop()
        started = loop.time()
        result = await client.submit(kernel_id, "query.user_groups", PARAMS, 5)
        elapsed = loop.time() - started
    finally:
        await serving.close()
    assert result.status is CallStatus.ANSWERED
    assert result.answer == {"operation": "query.user_groups", "params": PARAMS}
    assert result.refs == ("sha256:ab",)
    assert elapsed < 1
    status, _answer, _code = await row(owner, result.call_id)
    assert status == "answered"


async def test_without_notifications_a_call_is_answered_by_polling(system: Sessions) -> None:
    kernel_id = kernel()
    await hold(system, kernel_id)

    async def dead() -> psycopg.AsyncConnection[TupleRow]:
        raise OSError("down")

    async with Notifications(dead, ANSWERS_CHANNEL, retry_seconds=0.05) as lost:
        assert not await lost.wait_connected(0.1)
        server = CallServer(system, holder=HOLDER, poll_seconds=0.05)
        client = CallClient(system, process="api:knots-api-1:3", answers=lost, poll_seconds=0.05)
        serving = Serving(server, kernel_id, echo)
        try:
            result = await client.submit(kernel_id, "query.user", PARAMS, 5)
        finally:
            await serving.close()
    assert result.status is CallStatus.ANSWERED


async def test_a_call_answered_after_its_timeout_is_not_delivered(
    system: Sessions, person: Sessions, owner: Sessions
) -> None:
    """A person's scope cannot mark the call expired: the late answer meets a pending call. In
    system scope the client marks it expired itself; the answer then finds it final."""
    kernel_id = kernel()
    await hold(system, kernel_id)
    server = CallServer(system, holder=HOLDER)
    client = CallClient(person, process="api:knots-api-1:3", poll_seconds=0.05)
    waiting = asyncio.create_task(
        client.submit(kernel_id, "query.user", PARAMS, 0.4, scope=person_scope("internal"))
    )
    claimed: list[PendingCall] = []
    while not claimed:
        claimed = await server.claim(kernel_id)
    await asyncio.sleep(0.6)
    delivery = await server.answer(claimed[0], Answer(answer={"late": True}))
    result = await waiting
    assert delivery is Delivery.LATE
    assert result.status is CallStatus.EXPIRED
    assert result.answer is None
    assert await row(owner, result.call_id) == ("expired", None, None)
    worker = CallClient(system, process="worker:knots-worker-2:9", poll_seconds=0.05)
    waiting = asyncio.create_task(worker.submit(kernel_id, "query.user", PARAMS, 0.3))
    claimed = []
    while not claimed:
        claimed = await server.claim(kernel_id)
    result = await waiting
    assert result.status is CallStatus.EXPIRED
    assert await server.answer(claimed[0], Answer(answer={"late": True})) is Delivery.FINAL
    assert await row(owner, result.call_id) == ("expired", None, None)


async def test_a_slow_handler_is_cancelled_at_the_deadline_and_the_call_expires(
    system: Sessions, owner: Sessions
) -> None:
    """The next call of the same kernel is served once the slow one gave up, and the same slow
    handler lets it expire too."""
    kernel_id = kernel()
    await hold(system, kernel_id)
    cancelled = asyncio.Event()

    async def slow(_call: PendingCall) -> Answer:
        try:
            await asyncio.sleep(30)
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return Answer(answer={})

    server = CallServer(system, holder=HOLDER, poll_seconds=0.05, expire_every_seconds=0.05)
    client = CallClient(system, process="worker:knots-worker-2:9", poll_seconds=0.05)
    serving = Serving(server, kernel_id, slow)
    try:
        result = await client.submit(kernel_id, "query.user", PARAMS, 0.3)
        second = await client.submit(kernel_id, "query.user", PARAMS, 0.3)
    finally:
        await serving.close()
    assert cancelled.is_set()
    assert result.status is CallStatus.EXPIRED
    assert second.status is CallStatus.EXPIRED
    assert (await row(owner, result.call_id))[0] == "expired"


async def test_a_slow_kernel_never_delays_another_kernel(system: Sessions) -> None:
    slow_kernel, fast_kernel = kernel(), kernel()
    await hold(system, slow_kernel)
    await hold(system, fast_kernel)

    async def slow(_call: PendingCall) -> Answer:
        await asyncio.sleep(1)
        return Answer(answer={})

    server = CallServer(system, holder=HOLDER, poll_seconds=0.02)
    client = CallClient(system, process="worker:knots-worker-2:9", poll_seconds=0.02)
    serving = [Serving(server, slow_kernel, slow), Serving(server, fast_kernel, echo)]
    try:
        busy = asyncio.create_task(client.submit(slow_kernel, "query.user", PARAMS, 5))
        await asyncio.sleep(0.1)
        loop = asyncio.get_running_loop()
        started = loop.time()
        fast = await client.submit(fast_kernel, "query.user", PARAMS, 5)
        elapsed = loop.time() - started
        assert (await busy).status is CallStatus.ANSWERED
    finally:
        for s in serving:
            await s.close()
    assert fast.status is CallStatus.ANSWERED
    assert elapsed < 0.5


async def test_a_person_submits_within_clearance_and_reads_only_their_call(
    system: Sessions, person: Sessions
) -> None:
    """A call above the person's clearance: the insert is refused."""
    kernel_id = kernel()
    await hold(system, kernel_id)
    server = CallServer(system, holder=HOLDER, poll_seconds=0.02)
    client = CallClient(person, process="api:knots-api-1:3", poll_seconds=0.02)
    serving = Serving(server, kernel_id, echo)
    try:
        result = await client.submit(
            kernel_id,
            "query.user",
            PARAMS,
            5,
            classification=Classification.CONFIDENTIAL,
            scope=person_scope("confidential"),
        )
        with pytest.raises(DBAPIError):
            await client.submit(
                kernel_id,
                "query.user",
                PARAMS,
                5,
                classification=Classification.CID,
                scope=person_scope("confidential"),
            )
    finally:
        await serving.close()
    assert result.status is CallStatus.ANSWERED
    async with person() as session, session.begin():
        await person_scope("cid")(session)
        await session.execute(
            text("SELECT set_config('vibesoar.kernel_call', :id, true)"),
            {"id": "00000000-0000-4000-8000-000000000000"},
        )
        visible = (await session.execute(text("SELECT count(*) FROM kernel_calls"))).scalar_one()
    assert visible == 0


async def test_a_lost_lease_degrades_one_call_and_stops_serving(
    system: Sessions, owner: Sessions
) -> None:
    """A lease another process holds cannot be claimed. A call whose lease was lost is left
    pending for the next holder."""
    kernel_id = kernel()
    server = CallServer(system, holder=HOLDER, poll_seconds=0.02)
    with pytest.raises(LeaseLostError):
        await server.claim(kernel_id)
    await hold(system, kernel_id, holder="worker:knots-worker-3:1")
    with pytest.raises(LeaseLostError):
        await server.claim(kernel_id)
    await release(system, kernel_id)
    await hold(system, kernel_id)
    client = CallClient(system, process="worker:knots-worker-2:9", poll_seconds=0.02)
    waiting = asyncio.create_task(client.submit(kernel_id, "query.user", PARAMS, 0.5))
    claimed: list[PendingCall] = []
    while not claimed:
        claimed = await server.claim(kernel_id)
    await release(system, kernel_id)
    assert await server.answer(claimed[0], Answer(answer={})) is Delivery.LEASE_LOST
    assert (await row(owner, claimed[0].id))[0] == "pending"
    assert (await waiting).status is CallStatus.EXPIRED

    async def never(_call: PendingCall) -> Answer:
        raise AssertionError

    stop = asyncio.Event()
    with pytest.raises(LeaseLostError):
        await asyncio.wait_for(server.serve(kernel_id, never, stop=stop), 2)


async def test_a_handler_error_fails_only_its_call(system: Sessions, owner: Sessions) -> None:
    kernel_id = kernel()
    await hold(system, kernel_id)

    async def handler(call: PendingCall) -> Answer:
        if call.operation == "query.refused":
            raise CallFailedError("user_unknown")
        if call.operation == "query.broken":
            raise RuntimeError("MARKER-PARAM broke")
        if call.operation == "query.huge":
            return Answer(answer={"pad": "x" * (1024 * 1024)})
        return Answer(answer={}, refs=["bad ref"] if call.operation == "query.refs" else [])

    server = CallServer(system, holder=HOLDER, poll_seconds=0.02)
    client = CallClient(system, process="worker:knots-worker-2:9", poll_seconds=0.02)
    serving = Serving(server, kernel_id, handler)
    try:
        results = {
            op: await client.submit(kernel_id, op, PARAMS, 5)
            for op in ("query.refused", "query.broken", "query.huge", "query.refs", "query.ok")
        }
    finally:
        await serving.close()
    assert {op: (r.status, r.error_code) for op, r in results.items()} == {
        "query.refused": (CallStatus.FAILED, "user_unknown"),
        "query.broken": (CallStatus.FAILED, KERNEL_ERROR),
        "query.huge": (CallStatus.FAILED, CallRefusal.ANSWER_TOO_LARGE.value),
        "query.refs": (CallStatus.FAILED, CallRefusal.REFS_INVALID.value),
        "query.ok": (CallStatus.ANSWERED, None),
    }
    assert (await row(owner, results["query.broken"].call_id))[1] is None


@pytest.mark.parametrize(
    ("kernel_id", "operation", "params", "wait", "code"),
    [
        ("requests:x", "query.user", PARAMS, 1, CallRefusal.KERNEL_ID_INVALID),
        ("requests:src-a", "Query User", PARAMS, 1, CallRefusal.OPERATION_INVALID),
        ("requests:src-a", "query.user", {"pad": "x" * 16_384}, 1, CallRefusal.PARAMS_TOO_LARGE),
        ("requests:src-a", "query.user", {"n": float("inf")}, 1, CallRefusal.PARAMS_INVALID),
        ("requests:src-a", "query.user", {"s": "a\u0000b"}, 1, CallRefusal.PARAMS_INVALID),
        ("requests:src-a", "query.user", PARAMS, 0, CallRefusal.TIMEOUT_OUT_OF_BOUNDS),
        ("requests:src-a", "query.user", PARAMS, 601, CallRefusal.TIMEOUT_OUT_OF_BOUNDS),
    ],
)
async def test_a_call_the_table_cannot_hold_is_refused_before_any_statement(
    system: Sessions,
    owner: Sessions,
    kernel_id: str,
    operation: str,
    params: dict[str, JsonValue],
    wait: float,
    code: CallRefusal,
) -> None:
    client = CallClient(system, process="worker:knots-worker-2:9")
    with pytest.raises(CallRefusedError) as error:
        await client.submit(kernel_id, operation, params, wait)
    assert error.value.code is code
    async with owner() as session:
        count = (
            await session.execute(
                text("SELECT count(*) FROM kernel_calls WHERE kernel_id = :k"), {"k": kernel_id}
            )
        ).scalar_one()
    assert count == 0


async def test_overdue_calls_expire_and_final_calls_are_purged(
    system: Sessions, person: Sessions, owner: Sessions
) -> None:
    """The client reports an overdue call expired while it is still pending in the table."""
    kernel_id = kernel()
    client = CallClient(person, process="api:knots-api-1:3", poll_seconds=5)
    result = await client.submit(kernel_id, "query.user", PARAMS, 0.2, scope=person_scope("cid"))
    assert result.status is CallStatus.EXPIRED
    assert (await row(owner, result.call_id))[0] == "pending"
    async with system() as session, session.begin():
        assert await expire_overdue(session, kernel_id=kernel_id) == 1
    assert (await row(owner, result.call_id))[0] == "expired"
    async with system() as session, session.begin():
        assert await purge_final(session, older_than=timedelta(hours=1)) == 0
        purged = await purge_final(session, older_than=timedelta(0))
    assert purged >= 1
    async with owner() as session:
        left = (
            await session.execute(
                text("SELECT count(*) FROM kernel_calls WHERE kernel_id = :k"), {"k": kernel_id}
            )
        ).scalar_one()
    assert left == 0
