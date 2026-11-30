"""Isolation (NB-014): a notebook that sleeps in its tick delays neither another source's
tick nor a requests call of its own source. Two sources, real kernels, the event loop's
clock as the witness."""

import asyncio

from knots.protocol import TickOperation

from vibesoar_worker.kernels.tick import Code, Query, TickRequest, TickStatus

from .conftest import HostFactory, fast_settings, intake, needs_sandbox, requests_kernel

pytestmark = needs_sandbox

SLEEPY = "import knots\nknots.tick()\n__import__('time').sleep(30)\n"
EVENTS = TickRequest(TickOperation.EVENTS, since="2026-11-06T09:00:00+00:00")
QUERY = TickRequest(TickOperation.QUERY, query=Query("alerts"))


async def test_a_sleeping_tick_delays_nobody_else(make_host: HostFactory) -> None:
    """The requests kernel is warmed first (it starts at its first call), so only ticks are
    timed; the other ticks start once the sleeping tick is in its kernel."""
    host = make_host(
        intake("defender-xdr", SLEEPY),
        intake("sentinel"),
        requests_kernel("defender-xdr"),
        settings=fast_settings(),
    )
    await host.start()
    assert (await host.tick("requests:defender-xdr", QUERY)).status is TickStatus.DONE
    loop = asyncio.get_running_loop()
    began = loop.time()
    sleepy = asyncio.create_task(host.tick("intake:defender-xdr", EVENTS, timeout=3.0))
    await asyncio.sleep(0.2)
    other = await host.tick("intake:sentinel", EVENTS, timeout=3.0)
    other_at = loop.time() - began
    lookup = await host.tick("requests:defender-xdr", QUERY, timeout=3.0)
    lookup_at = loop.time() - began
    missed = await sleepy
    missed_at = loop.time() - began

    assert other.status is TickStatus.DONE
    assert lookup.status is TickStatus.DONE
    assert other_at < 1.0, other_at
    assert lookup_at < 1.0, lookup_at
    assert missed.code is Code.TICK_TIMEOUT
    assert 2.9 <= missed_at < 4.0, missed_at
    assert other.seconds < 0.5
    assert lookup.seconds < 0.5


async def test_a_full_queue_answers_kernel_busy_at_once(make_host: HostFactory) -> None:
    host = make_host(intake("fortianalyzer", SLEEPY), settings=fast_settings(queue=2))
    await host.start()
    first = asyncio.create_task(host.tick("intake:fortianalyzer", EVENTS, timeout=1.0))
    await asyncio.sleep(0.2)
    queued = [
        asyncio.create_task(host.tick("intake:fortianalyzer", EVENTS, timeout=1.0))
        for _ in range(2)
    ]
    await asyncio.sleep(0.05)
    loop = asyncio.get_running_loop()
    began = loop.time()
    busy = await host.tick("intake:fortianalyzer", EVENTS, timeout=1.0)
    assert busy.code is Code.KERNEL_BUSY
    assert loop.time() - began < 0.1
    await first
    await asyncio.gather(*queued)
