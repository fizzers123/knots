"""Nothing grows (NB-014, as ``flow_runs/test_fd_leaks.py``): over 10,000 ticks the
kernel's descriptors and resident size stay flat, and so do the worker's descriptors;
kernels started and stopped many times give back everything they opened."""

import asyncio

from knots.protocol import TickOperation

from vibesoar_worker.flows.metrics import open_fds
from vibesoar_worker.kernels.host import KernelHost
from vibesoar_worker.kernels.process import KernelProcess
from vibesoar_worker.kernels.tick import Query, TickRequest, TickStatus

from .conftest import HostFactory, PagePort, fast_settings, intake, needs_sandbox, requests_kernel

pytestmark = needs_sandbox

TICKS = 10_000
WARM_UP = 200
SLACK_FDS = 4
"""Descriptors the worker may add after the warm-up (a late pool connection, say)."""
RSS_GROWTH = 0.05
"""Allowed kernel RSS growth after the warm-up: 5 % (NB-003's threshold was 10 % an hour)."""
CODE = """import knots

items = knots.fetch("alerts", since=knots.cursor())
records = [dict(item["record"]) for item in items]
if items:
    knots.advance(items[-1]["record"]["occurredAt"])
"""


def fds() -> int:
    found = open_fds()
    assert found is not None
    return found


def kernel_process(host: KernelHost, kernel_id: str) -> KernelProcess:
    process = host._slots[kernel_id].process
    assert process is not None
    return process


async def test_descriptors_and_rss_stay_flat_over_10000_ticks(make_host: HostFactory) -> None:
    port = PagePort(count=20)
    host = make_host(
        intake("defender-xdr", CODE), settings=fast_settings(), ports=lambda _s, _r: port
    )
    await host.start()
    kernel = "intake:defender-xdr"
    request = TickRequest(TickOperation.EVENTS, since="2026-11-06T09:00:00+00:00")
    for _ in range(WARM_UP):
        assert (await host.tick(kernel, request)).status is TickStatus.DONE
    process = kernel_process(host, kernel)
    pid = process.pid
    worker_before, kernel_before = fds(), process.open_fds()
    rss_before = process.rss_bytes()
    assert kernel_before is not None
    assert rss_before is not None
    for _ in range(TICKS - WARM_UP):
        outcome = await host.tick(kernel, request)
        assert outcome.status is TickStatus.DONE
    assert process.pid == pid
    assert process.alive
    assert process.open_fds() == kernel_before
    assert fds() <= worker_before + SLACK_FDS
    rss_after = process.rss_bytes()
    assert rss_after is not None
    assert rss_after <= rss_before * (1 + RSS_GROWTH), (rss_before, rss_after)
    status = host.status(kernel)
    assert status is not None
    assert status.ticks == TICKS


async def test_kernels_started_and_stopped_leave_nothing_behind(make_host: HostFactory) -> None:
    """A first host warms up: the event loop's child watcher and the thread pool open their
    descriptors before the count starts."""
    spec = requests_kernel("defender-office")
    settings = fast_settings()
    query = TickRequest(TickOperation.QUERY, query=Query("alerts"))
    host = make_host(spec, settings=settings)
    await host.start()
    assert (await host.tick("requests:defender-office", query)).status is TickStatus.DONE
    await host.aclose()
    before = fds()
    for _ in range(30):
        process = KernelProcess(spec, settings)
        await process.start()
        await process.stop()
        assert not process.alive
    crashed = KernelProcess(spec, settings)
    await crashed.start()
    crashed.kill()
    await crashed.close()
    await asyncio.sleep(0.1)
    assert fds() <= before + SLACK_FDS
