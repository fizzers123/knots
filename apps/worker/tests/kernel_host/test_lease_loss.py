"""A lost lease stays lost (ND6, NB-014): the host's view and the lease's view of what
this process holds never part.

A host learns of a lost lease from the heartbeat or from the call queue (``claim``
refuses, an answer is refused). Either way the kernel stops, ``held()`` drops it, the
next poll may take it only with its advisory lock, and a tick goes through
``kernel_calls`` to whoever holds it now. Here the heartbeat is switched off, so only the
call queue can tell: the window in which the two views used to part."""

import asyncio
import time
from collections.abc import Callable

import pytest
from knots.protocol import TickOperation
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.kernels.lease import LOCK_NAMESPACE, LocalLeases, PostgresLeases
from vibesoar_worker.kernels.runtime import build_host
from vibesoar_worker.kernels.spec import StaticCatalog
from vibesoar_worker.kernels.tick import Code, Query, TickRequest

from .conftest import Sessions, fast_settings, requests_kernel

pytestmark = pytest.mark.serial
"""Serial: real TTLs and wall-clock waits (BD-008)."""

KERNEL = "requests:threat-intel"
QUERY = TickRequest(TickOperation.QUERY, query=Query("alerts"))
NewEngine = Callable[[], AsyncEngine]


async def _refused() -> AsyncConnection:
    raise OSError("cut off")


async def _no_heartbeat() -> frozenset[str]:
    """The next heartbeat has not come round yet."""
    return frozenset()


async def terminate_lock_sessions(owner: Sessions) -> int:
    """End the sessions that hold a kernel lease's advisory lock: in this test's database
    only, never another run's or stack's sessions (BD-008)."""
    async with owner() as session, session.begin():
        found = await session.execute(
            text(
                "SELECT pg_terminate_backend(pid) FROM (SELECT DISTINCT pid FROM pg_locks "
                "WHERE locktype = 'advisory' AND classid = CAST(:ns AS oid) AND objsubid = 2 "
                "AND database = (SELECT oid FROM pg_database WHERE datname = current_database())"
                ") l"
            ),
            {"ns": LOCK_NAMESPACE},
        )
        return len(found.all())


async def calls_by(owner: Sessions, kernel_id: str, process: str) -> int:
    async with owner() as session:
        found = await session.execute(
            text("SELECT count(*) FROM kernel_calls WHERE kernel_id = :k AND submitted_by = :p"),
            {"k": kernel_id, "p": process},
        )
        return int(found.scalar_one())


async def until(check: Callable[[], bool], seconds: float) -> None:
    began = time.monotonic()
    while not check():
        assert time.monotonic() - began < seconds, "timed out"
        await asyncio.sleep(0.02)


async def test_a_lease_the_call_queue_finds_lost_is_never_taken_back_from_memory(
    new_engine: NewEngine, owner: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cut off, the host's session ends and no new one opens; another process takes the
    lease. Only the call queue can tell this host now (claim: not the holder), through
    polls cut off and back. Its tick then goes through the queue to the other process,
    which serves nothing here."""
    catalog = StaticCatalog([requests_kernel("threat-intel", capability="ueba")])
    runtime = await build_host(new_engine(), catalog, settings=fast_settings())
    assert runtime is not None
    a = runtime.host
    leases = a._leases
    assert isinstance(leases, PostgresLeases)
    other = PostgresLeases(new_engine(), holder="worker:b:2:abcdef", heartbeat_seconds=0.5)
    try:
        assert a.held() == [KERNEL]
        monkeypatch.setattr(leases, "heartbeat", _no_heartbeat)
        monkeypatch.setattr(leases, "_open", _refused)
        assert await terminate_lock_sessions(owner) == 1
        assert await other.acquire(KERNEL)
        await until(lambda: a.held() == [], seconds=5)
        for _ in range(5):
            await a.refresh()
            assert a.held() == []
            assert not leases.valid(KERNEL)
            assert KERNEL not in leases.held()
        monkeypatch.undo()
        monkeypatch.setattr(leases, "heartbeat", _no_heartbeat)
        for _ in range(5):
            await a.refresh()
            assert a.held() == []
            assert a.status(KERNEL) is None
        outcome = await a.tick(KERNEL, QUERY, timeout=0.5)
        assert outcome.code is Code.TICK_TIMEOUT, outcome
        assert await calls_by(owner, KERNEL, a.holder) == 1
    finally:
        await runtime.aclose()
        await other.aclose()


async def test_a_lease_given_up_frees_its_lock_and_a_dead_session_loses_every_lease(
    new_engine: NewEngine, owner: Sessions
) -> None:
    """A lease given up is out of this process's view before anything awaits, and its
    advisory lock goes with it (session locks stack: never held twice). When the session
    has ended, giving one lease up finds out, and every lease goes."""
    lost: list[frozenset[str]] = []
    first = PostgresLeases(new_engine(), holder="worker:a:1:aaaaab", heartbeat_seconds=5.0)
    second = PostgresLeases(new_engine(), holder="worker:b:2:bbbbbc", heartbeat_seconds=5.0)
    try:
        await first.start(lost.append)
        for kernel_id in (KERNEL, "intake:sentinel", "intake:defender-xdr"):
            assert await first.acquire(kernel_id)
        assert first.forfeit(frozenset({"intake:nothing-here"})) is None
        given_up = first.forfeit(frozenset({KERNEL}))
        assert KERNEL not in first.held()
        assert not first.valid(KERNEL)
        assert given_up is not None
        await given_up
        assert await second.acquire(KERNEL)
        assert not await first.acquire(KERNEL)
        assert first.held() == frozenset({"intake:sentinel", "intake:defender-xdr"})
        assert lost == []
        assert await terminate_lock_sessions(owner) == 2
        dead = first.forfeit(frozenset({"intake:sentinel"}))
        assert dead is not None
        await dead
        assert lost == [frozenset({"intake:defender-xdr"})]
        assert first.held() == frozenset()
        assert not first.healthy
    finally:
        await first.aclose()
        await second.aclose()


class StaleLeases(LocalLeases):
    """Held, but the last confirmed heartbeat is too old to use (cut off)."""

    def valid(self, kernel_id: str) -> bool:
        return False


async def test_a_lease_that_is_no_longer_valid_is_not_listed_and_not_ticked_here() -> None:
    """Never a local tick, and never ``lease_lost`` at once: the tick waits for the next
    heartbeat's word."""
    host = KernelHost(
        catalog=StaticCatalog([requests_kernel("threat-intel", capability="ueba")]),
        leases=StaleLeases(),
        settings=fast_settings(),
    )
    await host.start()
    try:
        assert host.held() == []
        assert host.statuses() == []
        began = time.monotonic()
        outcome = await host.tick(KERNEL, QUERY, timeout=0.5)
        assert outcome.code is Code.TICK_TIMEOUT, outcome
        assert time.monotonic() - began >= 0.4
    finally:
        await host.aclose()
