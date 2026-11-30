"""The restart rules (ADR 0021 section 4, NB-014): two missed ticks, a memory overrun and
a crash restart the kernel; the daily restart comes with an injected clock; a promotion, a
rollback and a stop replace the kernel within one poll interval plus one start; a call in
progress finishes on the process it started on; a requests kernel stops when idle."""

import asyncio
import time
from collections.abc import Callable

import pytest
from knots.protocol import TickOperation
from knots.sandbox import Limits
from prometheus_client import REGISTRY

from vibesoar_contracts.notebooks import KernelRestartReason, KernelState
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.kernels.process import KernelProcess
from vibesoar_worker.kernels.spec import KernelSpec, StaticCatalog
from vibesoar_worker.kernels.tick import Code, Query, TickRequest, TickStatus

from .conftest import Clock, HostFactory, fast_settings, intake, needs_sandbox, requests_kernel

pytestmark = [needs_sandbox, pytest.mark.serial]
"""Serial: restart budgets in wall-clock time (BD-008)."""

EVENTS = TickRequest(TickOperation.EVENTS, since="2026-11-06T09:00:00+00:00")
QUERY = TickRequest(TickOperation.QUERY, query=Query("alerts"))
XDR = "intake:defender-xdr"


def restarts(kernel_id: str, reason: KernelRestartReason) -> float:
    found = REGISTRY.get_sample_value(
        "knots_kernel_restarts_total", {"kernel": kernel_id, "reason": reason.value}
    )
    return found or 0.0


async def until(check: Callable[[], bool], seconds: float = 10.0) -> float:
    """Wait until ``check()``; how long it took."""
    began = time.monotonic()
    while not check():
        assert time.monotonic() - began < seconds, "timed out"
        await asyncio.sleep(0.01)
    return time.monotonic() - began


async def running(host: KernelHost, kernel_id: str) -> int:
    await until(lambda: host.pid(kernel_id) is not None)
    pid = host.pid(kernel_id)
    assert pid is not None
    return pid


async def test_two_missed_ticks_restart_the_kernel(make_host: HostFactory) -> None:
    """One missed tick is not yet a restart."""
    sleepy = "import knots\nknots.tick()\n__import__('time').sleep(60)\n"
    host = make_host(intake("defender-xdr", sleepy))
    await host.start()
    pid = await running(host, XDR)
    before = restarts(XDR, KernelRestartReason.MISSED_TICKS)
    first = await host.tick(XDR, EVENTS, timeout=0.5)
    assert first.code is Code.TICK_TIMEOUT
    assert host.pid(XDR) == pid
    status = host.status(XDR)
    assert status is not None
    assert status.missed_ticks == 1
    second = await host.tick(XDR, EVENTS, timeout=0.5)
    assert second.code is Code.TICK_TIMEOUT
    assert restarts(XDR, KernelRestartReason.MISSED_TICKS) == before + 1
    assert await running(host, XDR) != pid
    status = host.status(XDR)
    assert status is not None
    assert (status.last_restart_reason, status.missed_ticks) == (
        KernelRestartReason.MISSED_TICKS,
        0,
    )


async def test_a_memory_overrun_restarts_the_kernel(make_host: HostFactory) -> None:
    """State kept across ticks (in ``builtins``, which no fresh namespace clears) grows
    the resident size over the kill limit."""
    hoard = (
        "import knots\nknots.tick()\nkeep = __import__('builtins')\n"
        "keep.__dict__.setdefault('hoard', []).append(b'x' * (40 * 1024 * 1024))\n"
    )
    host = make_host(intake("sentinel", hoard), settings=fast_settings(rss_limit_mb=64))
    await host.start()
    pid = await running(host, "intake:sentinel")
    before = restarts("intake:sentinel", KernelRestartReason.MEMORY)
    outcome = await host.tick("intake:sentinel", EVENTS)
    assert outcome.status is TickStatus.DONE
    if restarts("intake:sentinel", KernelRestartReason.MEMORY) == before:
        await host.tick("intake:sentinel", EVENTS)
    assert restarts("intake:sentinel", KernelRestartReason.MEMORY) == before + 1
    assert await running(host, "intake:sentinel") != pid


async def test_a_memory_error_restarts_the_kernel(make_host: HostFactory) -> None:
    """``RLIMIT_AS`` refuses the allocation: the tick fails with ``MemoryError``."""
    greedy = "import knots\nknots.tick()\nblob = bytearray(3 * 1024 * 1024 * 1024)\n"
    host = make_host(intake("fortianalyzer", greedy))
    await host.start()
    pid = await running(host, "intake:fortianalyzer")
    before = restarts("intake:fortianalyzer", KernelRestartReason.MEMORY)
    outcome = await host.tick("intake:fortianalyzer", EVENTS)
    assert outcome.error is not None
    assert outcome.error.type == "MemoryError"
    assert restarts("intake:fortianalyzer", KernelRestartReason.MEMORY) == before + 1
    assert await running(host, "intake:fortianalyzer") != pid


async def test_a_crash_restarts_the_kernel_after_a_backoff(make_host: HostFactory) -> None:
    crash = "import knots\nknots.tick()\n__import__('os')._exit(3)\n"
    host = make_host(intake("dlp-gateway", crash), settings=fast_settings(backoff_seconds=0.3))
    await host.start()
    pid = await running(host, "intake:dlp-gateway")
    before = restarts("intake:dlp-gateway", KernelRestartReason.CRASH)
    outcome = await host.tick("intake:dlp-gateway", EVENTS)
    assert outcome.code is Code.KERNEL_LOST
    assert restarts("intake:dlp-gateway", KernelRestartReason.CRASH) == before + 1
    status = host.status("intake:dlp-gateway")
    assert status is not None
    assert status.state is KernelState.RESTARTING
    waited_for_the_backoff = await until(lambda: host.pid("intake:dlp-gateway") is not None)
    assert waited_for_the_backoff >= 0.2
    assert host.pid("intake:dlp-gateway") != pid


async def test_a_crash_while_idle_restarts_the_kernel(make_host: HostFactory) -> None:
    host = make_host(intake("report-phishing"))
    await host.start()
    pid = await running(host, "intake:report-phishing")
    before = restarts("intake:report-phishing", KernelRestartReason.CRASH)
    import os
    import signal

    os.kill(pid, signal.SIGKILL)
    await until(lambda: host.pid("intake:report-phishing") not in (None, pid))
    assert restarts("intake:report-phishing", KernelRestartReason.CRASH) == before + 1


async def test_the_daily_restart_uses_the_hosts_clock(make_host: HostFactory) -> None:
    clock = Clock()
    host = make_host(intake("threat-intel"), clock=clock)
    await host.start()
    pid = await running(host, "intake:threat-intel")
    before = restarts("intake:threat-intel", KernelRestartReason.DAILY)
    clock.advance(23.9 * 3600)
    await asyncio.sleep(1.5)
    assert host.pid("intake:threat-intel") == pid
    clock.advance(0.2 * 3600)
    await until(lambda: host.pid("intake:threat-intel") not in (None, pid), seconds=3)
    assert restarts("intake:threat-intel", KernelRestartReason.DAILY) == before + 1
    assert (await host.tick("intake:threat-intel", EVENTS)).status is TickStatus.DONE


async def replaced_within(
    host: KernelHost, catalog: StaticCatalog, change: list[KernelSpec], kernel_id: str
) -> tuple[float, int]:
    pid = await running(host, kernel_id)
    catalog.specs = change
    took = await until(lambda: host.pid(kernel_id) not in (None, pid))
    return took, pid


async def test_a_promotion_a_rollback_and_a_stop_replace_the_kernel_in_time(
    make_host: HostFactory,
) -> None:
    settings = fast_settings(poll_seconds=0.5)
    v1, v2 = intake("sentinel", version=1), intake("sentinel", "import knots\nx = 2\n", version=2)
    catalog = StaticCatalog([v1])
    host = make_host(catalog=catalog, settings=settings)
    began = time.monotonic()
    await host.start()
    one_start_on_this_machine_now = time.monotonic() - began
    kernel = "intake:sentinel"
    budget = settings.poll_seconds + one_start_on_this_machine_now + 0.5

    took, _ = await replaced_within(host, catalog, [v2], kernel)
    assert took <= budget, (took, budget)
    status = host.status(kernel)
    assert status is not None
    assert (status.version, status.last_restart_reason) == (2, KernelRestartReason.NEW_VERSION)

    took, _ = await replaced_within(host, catalog, [v1], kernel)
    assert took <= budget, (took, budget)
    status = host.status(kernel)
    assert status is not None
    assert (status.version, status.last_restart_reason) == (1, KernelRestartReason.ROLLBACK)

    pid = await running(host, kernel)
    catalog.specs = []
    took = await until(lambda: host.pid(kernel) is None and kernel not in host.kernel_ids())
    assert took <= budget, (took, budget)
    outcome = await host.tick(kernel, EVENTS)
    assert outcome.code is Code.KERNEL_STOPPED
    assert not _alive(pid)


def _alive(pid: int) -> bool:
    import os

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


async def test_a_call_in_progress_finishes_on_its_own_process(make_host: HostFactory) -> None:
    """The poll sees the new version while the tick still runs; the tick finishes on
    version 1."""
    slow = "import knots\nknots.tick()\n__import__('time').sleep(1.0)\n"
    v1 = intake("defender-xdr", slow, version=1)
    catalog = StaticCatalog([v1])
    host = make_host(catalog=catalog)
    await host.start()
    pid = await running(host, XDR)
    tick = asyncio.create_task(host.tick(XDR, EVENTS, timeout=5.0))
    await asyncio.sleep(0.2)
    catalog.specs = [intake("defender-xdr", version=2)]
    await asyncio.sleep(0.5)
    assert host.pid(XDR) == pid
    outcome = await tick
    assert outcome.status is TickStatus.DONE
    await until(lambda: host.pid(XDR) not in (None, pid))
    status = host.status(XDR)
    assert status is not None
    assert status.version == 2


async def test_a_requests_kernel_stops_when_idle_and_starts_at_the_next_call(
    make_host: HostFactory,
) -> None:
    clock = Clock()
    host = make_host(requests_kernel("defender-office"), clock=clock)
    await host.start()
    kernel = "requests:defender-office"
    status = host.status(kernel)
    assert status is not None
    assert status.state is KernelState.IDLE
    assert (await host.tick(kernel, QUERY)).status is TickStatus.DONE
    pid = host.pid(kernel)
    assert pid is not None
    clock.advance(14 * 60)
    await asyncio.sleep(1.5)
    assert host.pid(kernel) == pid
    clock.advance(2 * 60)
    await until(lambda: host.pid(kernel) is None, seconds=3)
    status = host.status(kernel)
    assert status is not None
    assert (status.state, status.queue_limit, status.idle_stop_minutes) == (KernelState.IDLE, 4, 15)
    assert (await host.tick(kernel, QUERY)).status is TickStatus.DONE
    assert host.pid(kernel) not in (None, pid)


async def test_a_kernel_that_cannot_start_degrades_and_retries(
    make_host: HostFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A launcher that cannot confine never runs the notebook: the start fails closed,
    ``/readyz`` names the kernel, the host retries after its backoff, and a tick is
    ``kernel_unavailable`` at once."""
    monkeypatch.setattr(KernelProcess, "limits", lambda _self: Limits(open_files=10**9))
    host = make_host(intake("citrix", capability="identity"))
    await host.start()
    await asyncio.sleep(0.5)
    assert host.readiness_warnings() == ["kernel_unavailable:intake:citrix"]
    outcome = await host.tick("intake:citrix", EVENTS, timeout=0.3)
    assert outcome.code is Code.KERNEL_UNAVAILABLE
    monkeypatch.undo()
    await until(lambda: host.pid("intake:citrix") is not None)
    assert host.readiness_warnings() == []


async def test_a_lost_lease_ends_the_tick_in_progress_at_once(make_host: HostFactory) -> None:
    """The next holder may already run the kernel: no tick waits for its end here."""
    sleepy = "import knots\nknots.tick()\n__import__('time').sleep(60)\n"
    host = make_host(intake("sentinel", sleepy))
    await host.start()
    pid = await running(host, "intake:sentinel")
    tick = asyncio.create_task(host.tick("intake:sentinel", EVENTS, timeout=30.0))
    await asyncio.sleep(0.3)
    host._lost(frozenset({"intake:sentinel"}))
    outcome = await asyncio.wait_for(tick, 5)
    assert outcome.code is Code.LEASE_LOST
    await until(lambda: not _alive(pid), seconds=5)
