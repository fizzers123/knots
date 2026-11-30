"""The lease (ND6, NB-014) on a throwaway database as ``app_rw``: an advisory lock plus a
heartbeat in ``kernel_leases``. Two "worker processes" here are two engines with a host
each; the isolated stack runs the same with two real processes (``test_stack.py``)."""

import asyncio
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from knots.protocol import TickOperation
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

from vibesoar_db.rls import system_sessions
from vibesoar_layers.calls import CallClient
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.kernels.lease import LOCK_NAMESPACE, TTL_SECONDS, LocalLeases, PostgresLeases
from vibesoar_worker.kernels.runtime import HostRuntime, build_host, call_tick
from vibesoar_worker.kernels.settings import KernelSettings
from vibesoar_worker.kernels.spec import StaticCatalog
from vibesoar_worker.kernels.tick import Code, TickRequest, TickStatus

from .conftest import Clock, Sessions, fast_settings, intake, needs_sandbox

pytestmark = pytest.mark.serial
"""Serial: real TTLs and wall-clock waits (BD-008)."""

SOURCES = ("defender-xdr", "sentinel", "fortianalyzer")
EVENTS = TickRequest(TickOperation.EVENTS, since="2026-11-06T09:00:00+00:00")
NewEngine = Callable[[], AsyncEngine]


async def rows(owner: Sessions) -> dict[str, str]:
    async with owner() as session:
        found = await session.execute(text("SELECT kernel_id, holder FROM kernel_leases"))
        return {str(k): str(h) for k, h in found}


async def terminate_lock_sessions(owner: Sessions) -> int:
    """What a killed worker does to its sessions: they end, and their locks with them. In
    this test's database only, never another run's or stack's sessions (BD-008)."""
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


async def until(check: Callable[[], bool], seconds: float) -> float:
    began = time.monotonic()
    while not check():
        assert time.monotonic() - began < seconds, "timed out"
        await asyncio.sleep(0.02)
    return time.monotonic() - began


async def test_one_holder_per_kernel(new_engine: NewEngine, owner: Sessions) -> None:
    """Without the lock nothing is written, even with the row's holder's name."""
    first = PostgresLeases(new_engine(), holder="worker:a:1:aaaaaa", heartbeat_seconds=0.5)
    second = PostgresLeases(new_engine(), holder="worker:b:2:bbbbbb", heartbeat_seconds=0.5)
    try:
        await first.start(lambda _ids: None)
        await second.start(lambda _ids: None)
        kernels = [f"intake:{s}" for s in SOURCES]
        got = await asyncio.gather(
            *(lease.acquire(k) for k in kernels for lease in (first, second))
        )
        assert sum(got) == len(kernels)
        assert first.held().isdisjoint(second.held())
        assert first.held() | second.held() == set(kernels)
        holders = await rows(owner)
        assert {k: holders[k] for k in kernels} == {
            **{k: first.holder for k in first.held()},
            **{k: second.holder for k in second.held()},
        }
        third = PostgresLeases(new_engine(), holder=first.holder, heartbeat_seconds=0.5)
        held_by_second = sorted(second.held())
        if held_by_second:
            assert not await third.acquire(held_by_second[0])
            assert (await rows(owner))[held_by_second[0]] == second.holder
        await third.aclose()
    finally:
        await first.aclose()
        await second.aclose()
    assert not {k for k in await rows(owner) if k.startswith("intake:")} & set(
        f"intake:{s}" for s in SOURCES
    )


async def test_a_dead_holders_lease_moves_at_once_and_it_learns_it_lost(
    new_engine: NewEngine, owner: Sessions
) -> None:
    """The row is still fresh when the second holder acquires: the lock decides."""
    lost: list[frozenset[str]] = []
    first = PostgresLeases(new_engine(), holder="worker:a:1:cccccc", heartbeat_seconds=0.3)
    second = PostgresLeases(new_engine(), holder="worker:b:2:dddddd", heartbeat_seconds=0.3)
    kernel = "requests:threat-intel"
    try:
        await first.start(lost.append)
        await second.start(lambda _ids: None)
        assert await first.acquire(kernel)
        assert not await second.acquire(kernel)
        assert await terminate_lock_sessions(owner) == 1
        began = time.monotonic()
        assert await second.acquire(kernel)
        assert time.monotonic() - began < TTL_SECONDS
        assert (await rows(owner))[kernel] == second.holder
        await until(lambda: bool(lost), seconds=3)
        assert lost == [frozenset({kernel})]
        assert not first.valid(kernel)
        assert first.held() == frozenset()
    finally:
        await first.aclose()
        await second.aclose()


async def test_a_holder_cut_off_stops_counting_its_lease_before_the_ttl(
    new_engine: NewEngine,
) -> None:
    clock = Clock()
    lease = PostgresLeases(
        new_engine(), holder="worker:a:1:eeeeee", heartbeat_seconds=3.0, clock=clock
    )
    try:
        assert await lease.acquire("gold:identity")
        assert lease.valid("gold:identity")
        clock.advance(TTL_SECONDS - 3.0)
        assert not lease.valid("gold:identity")
        assert await lease.heartbeat() == frozenset()
        assert lease.valid("gold:identity")
    finally:
        await lease.aclose()


async def _refused() -> AsyncConnection:
    raise OSError("cut off")


async def runtime(engine: AsyncEngine, specs: StaticCatalog) -> HostRuntime:
    built = await build_host(engine, specs, settings=fast_settings(heartbeat_seconds=0.5))
    assert built is not None
    return built


@needs_sandbox
async def test_two_hosts_run_one_kernel_per_source_and_a_dead_holders_kernels_move(
    new_engine: NewEngine, owner: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A tick from the process that does not hold the kernel goes through the queue. When
    the holder is cut off from the database, its session ends and it cannot reconnect: the
    kernels move. Back on the network, the leases stay with the other worker, and the
    first one's ticks go the other way through the queue."""
    catalog = StaticCatalog([intake(s) for s in SOURCES])
    kernels = sorted(f"intake:{s}" for s in SOURCES)
    first = await runtime(new_engine(), catalog)
    second = await runtime(new_engine(), catalog)
    try:
        a, b = first.host, second.host
        assert a.held() == kernels
        assert b.held() == []
        await until(lambda: all(a.pid(k) for k in kernels), seconds=10)
        assert all(b.pid(k) is None for k in kernels)
        pids = {k: a.pid(k) for k in kernels}
        holders = await rows(owner)
        assert {holders[k] for k in kernels} == {a.holder}

        remote = await b.tick("intake:sentinel", EVENTS, timeout=5)
        assert remote.status is TickStatus.DONE, remote
        assert remote.number == 1

        monkeypatch.setattr(a._leases, "_open", _refused)
        assert await terminate_lock_sessions(owner) == 1
        began = time.monotonic()
        await until(lambda: b.held() == kernels, seconds=TTL_SECONDS)
        await until(lambda: all(b.pid(k) for k in kernels), seconds=TTL_SECONDS)
        moved = time.monotonic() - began
        assert moved < TTL_SECONDS, moved
        await until(lambda: all(a.pid(k) is None for k in kernels), seconds=5)
        assert a.held() == []
        assert not set(pids.values()) & {b.pid(k) for k in kernels}
        holders = await rows(owner)
        assert {holders[k] for k in kernels} == {b.holder}
        local = await b.tick("intake:sentinel", EVENTS, timeout=5)
        assert local.status is TickStatus.DONE
        monkeypatch.undo()
        back = await a.tick("intake:sentinel", EVENTS, timeout=5)
        assert back.status is TickStatus.DONE
    finally:
        await first.aclose()
        await second.aclose()


class NeverLeases(LocalLeases):
    """A process that never gets the lease: another one holds it, or nobody."""

    async def acquire(self, kernel_id: str) -> bool:
        return False


async def test_a_call_to_a_kernel_nobody_holds_fails_fast(new_engine: NewEngine) -> None:
    """No live holder: the caller degrades at once instead of waiting for its timeout; a
    raw call without the check expires at its deadline and is never answered late."""
    engine = new_engine()
    sessions = system_sessions(engine)
    host = KernelHost(
        catalog=StaticCatalog([intake("citrix", capability="identity")]),
        leases=NeverLeases(),
        settings=fast_settings(),
        client=CallClient(sessions, process="worker:c:3:ffffff"),
        sessions=sessions,
    )
    await host.start()
    try:
        began = time.monotonic()
        outcome = await host.tick("intake:citrix", EVENTS, timeout=5.0)
        assert outcome.code is Code.KERNEL_UNAVAILABLE
        assert time.monotonic() - began < 1.0
    finally:
        await host.aclose()
    raw = await call_tick(engine, "intake:citrix", EVENTS, timeout=1.0, process="cli:kernels-test")
    assert raw.code is Code.TICK_TIMEOUT


def test_the_switch_is_off_by_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("VIBESOAR_KERNELS_ENABLED", raising=False)
    folder_without_env_file = tmp_path
    monkeypatch.chdir(folder_without_env_file)
    assert KernelSettings().enabled is False
