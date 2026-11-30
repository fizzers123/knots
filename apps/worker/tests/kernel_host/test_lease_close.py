"""Closing the leases (NB-014c): ``PostgresLeases.aclose`` leaves no row of its holder in
``kernel_leases``, even with a heartbeat in flight or a lease lost before the close.

The heartbeat is held at the right point by a second session that locks the lease's row
(``FOR UPDATE``): the heartbeat's ``UPDATE`` waits on it until that session commits.
"""

import asyncio
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

import pytest
import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from vibesoar_worker.kernels.lease import TTL_SECONDS, PostgresLeases

from .conftest import Sessions

pytestmark = pytest.mark.serial
"""Serial: real heartbeats and row locks (BD-008)."""

NewEngine = Callable[[], AsyncEngine]


async def rows(owner: Sessions) -> dict[str, str]:
    async with owner() as session:
        found = await session.execute(text("SELECT kernel_id, holder FROM kernel_leases"))
        return {str(k): str(h) for k, h in found}


async def eventually(check: Callable[[], Awaitable[bool]], seconds: float) -> None:
    began = time.monotonic()
    while not await check():
        assert time.monotonic() - began < seconds, "timed out"
        await asyncio.sleep(0.02)


@asynccontextmanager
async def row_locked(
    owner: Sessions, kernel_id: str
) -> AsyncIterator[Callable[[], Awaitable[bool]]]:
    """Lock the lease's row until the block ends; yields "is a session waiting on it?"."""
    async with owner() as blocker, blocker.begin():
        await blocker.execute(
            text("SELECT 1 FROM kernel_leases WHERE kernel_id = :kernel_id FOR UPDATE"),
            {"kernel_id": kernel_id},
        )
        pid = (await blocker.execute(text("SELECT pg_backend_pid()"))).scalar_one()

        async def waited_on() -> bool:
            async with owner() as session:
                return await _blocked_by(session, int(pid))

        yield waited_on


async def _blocked_by(session: AsyncSession, pid: int) -> bool:
    found = await session.execute(
        text("SELECT count(*) FROM pg_stat_activity WHERE :pid = ANY(pg_blocking_pids(pid))"),
        {"pid": pid},
    )
    return int(found.scalar_one()) > 0


async def test_close_waits_for_a_heartbeat_in_flight_and_leaves_no_row(
    new_engine: NewEngine, owner: Sessions
) -> None:
    """The heartbeat runs every 3 s, the default, so its own limit (6 s) never fires in
    this test; the close starts while the heartbeat is in flight."""
    lease = PostgresLeases(new_engine(), holder="worker:a:1:c1c1c1", heartbeat_seconds=3.0)
    kernel = "intake:close-in-flight"
    try:
        with structlog.testing.capture_logs() as logs:
            await lease.start(lambda _ids: None)
            assert await lease.acquire(kernel)
            async with row_locked(owner, kernel) as waited_on:
                await eventually(waited_on, seconds=TTL_SECONDS)
                closing = asyncio.create_task(lease.aclose())
                early, _ = await asyncio.wait({closing}, timeout=0.3)
            await closing
        assert kernel not in await rows(owner)
        assert not early, "aclose waits for the heartbeat, it never cancels its statement"
        events = [entry["event"] for entry in logs]
        assert "kernels.lease_heartbeat_failed" not in events
        assert "kernels.lease_release_failed" not in events
    finally:
        await lease.aclose()


async def test_close_removes_the_row_of_a_lease_lost_before_it(
    new_engine: NewEngine, owner: Sessions
) -> None:
    """The heartbeat takes longer than twice its interval, so the lease is lost; its row
    outlives the session until the close."""
    lost: list[frozenset[str]] = []
    lease = PostgresLeases(new_engine(), holder="worker:a:1:c2c2c2", heartbeat_seconds=0.3)
    kernel = "intake:close-after-loss"
    try:
        await lease.start(lost.append)
        assert await lease.acquire(kernel)
        async with row_locked(owner, kernel) as waited_on:
            await eventually(waited_on, seconds=TTL_SECONDS)
            await eventually(lambda: _true(bool(lost)), seconds=TTL_SECONDS)
        assert lost == [frozenset({kernel})]
        assert lease.held() == frozenset()
        assert (await rows(owner))[kernel] == lease.holder
    finally:
        await lease.aclose()
    assert kernel not in await rows(owner)


async def test_close_never_removes_a_row_whose_lock_another_session_holds(
    new_engine: NewEngine, owner: Sessions
) -> None:
    """The sweep of :meth:`aclose` writes only with the lock, as :meth:`acquire` does: a
    session with the same holder name that took the kernel since keeps its row. The first
    session ended with the loss, so the lock is free once PostgreSQL has ended it."""
    first = PostgresLeases(new_engine(), holder="worker:a:1:c3c3c3", heartbeat_seconds=0.3)
    again = PostgresLeases(new_engine(), holder=first.holder, heartbeat_seconds=0.3)
    kernel = "intake:close-taken-over"
    try:
        await first.start(lambda _ids: None)
        assert await first.acquire(kernel)
        async with row_locked(owner, kernel) as waited_on:
            await eventually(waited_on, seconds=TTL_SECONDS)
            await eventually(lambda: _true(not first.held()), seconds=TTL_SECONDS)
        await eventually(lambda: again.acquire(kernel), seconds=TTL_SECONDS)
        with structlog.testing.capture_logs() as logs:
            await first.aclose()
        assert (await rows(owner))[kernel] == again.holder
        swept = [entry for entry in logs if entry["event"] == "kernels.lease_swept"]
        assert [(entry["kernels"], entry["kept"]) for entry in swept] == [([], 1)]
        assert again.valid(kernel)
    finally:
        await first.aclose()
        await again.aclose()
    assert kernel not in await rows(owner)


async def _true(value: bool) -> bool:
    return value
