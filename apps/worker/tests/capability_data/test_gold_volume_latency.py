"""Gold at bank volume stays within 250 ms p95 after the Silver commit, and its cost follows
the changes, not the store (ND11a, NB-035, ``benchmark``).

Detection's test notebook with ``silver.signals`` read as ``changes`` (every home source),
in its long-lived kernel on a kernel host, ``LISTEN knots_silver_changed``, the default
debounce of 200 ms. A sample runs from the end of a Silver commit (one signal,
``notify_silver_changed`` in the transaction) until its Gold alert is visible to a new
transaction (polled every 2 ms). The bootstrap of the store runs before the samples: it is
off the 250 ms path by design (bounded chunks after a start, a new version or a moved
lease; a Silver commit never starts it).

- **one source per commit, 5,000 then 50,000 stored**: the same commits over a store ten
  times as large give the same p95 within noise (at most 1.5 times plus 25 ms), and both
  stay within 250 ms;
- **nine sources in one poll over 50,000 stored**: one commit of each of the nine home
  sources at a random point of a 5 s poll (NB-003), so some land inside the debounce
  window and wait for it.

A measurement stalled by other work on the shared machine is taken again, at most
``ATTEMPTS`` times in all (the backlog's rule for benchmarks).
"""

import asyncio
import json
import math
import random
import time
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from typing import Final

import pytest
from pydantic import JsonValue
from sqlalchemy import func, select, text

from vibesoar_contracts.enums import Capability
from vibesoar_db import models as db
from vibesoar_layers.datasets import RecordWrite, RecordWriter
from vibesoar_worker.capability_data.catalog import StaticNotebooks
from vibesoar_worker.capability_data.notify import SilverChange, notify_silver_changed
from vibesoar_worker.capability_data.port import readable_sources
from vibesoar_worker.capability_data.runtime import GoldTickStatus
from vibesoar_worker.capability_data.settings import GoldSettings

from .conftest import T0, Sessions, gold_notebook, needs_sandbox, signal
from .support import World, Worlds, until

pytestmark = [pytest.mark.benchmark, needs_sandbox]

BUDGET_MS: Final = 250.0
SMALL: Final = 5_000
LARGE: Final = 50_000
SAMPLES: Final = 40
ATTEMPTS: Final = 3
SOURCES: Final = readable_sources(Capability.DETECTION, "signals")
VISIBLE: Final = text(
    "SELECT 1 FROM gold_records WHERE capability = 'detection' AND dataset = 'alerts' "
    "AND record_key = :key"
)


def p95(samples: list[float]) -> float:
    ordered = sorted(samples)
    return ordered[math.ceil(0.95 * len(ordered)) - 1]


def writer(source: str) -> RecordWriter:
    return RecordWriter.silver(
        source=source,
        notebook_id=f"detection/silver-{source}",
        notebook_version=1,
        outputs=["silver.signals"],
    )


def observed(n: int) -> datetime:
    """Distinct and in the past for every sample number (milliseconds after ``T0``)."""
    return T0 + timedelta(milliseconds=n)


def record(source: str, n: int) -> dict[str, JsonValue]:
    found = signal(0)
    found["externalId"] = f"{source}-{n}"
    found["observedAt"] = observed(n).isoformat()
    return found


async def fill(sessions: Sessions, start: int, stop: int) -> None:
    """Silver signals ``start`` to ``stop`` of the sentinel source, 5,000 a transaction."""
    found = writer("sentinel")
    for first in range(start, stop, 5000):
        prepared, refused = found.prepare_all(
            [
                RecordWrite("silver.signals", record("sentinel", n), observed_at=observed(n))
                for n in range(first, min(first + 5000, stop))
            ]
        )
        assert not refused
        async with sessions() as session, session.begin():
            await found.write(session, prepared)
            await notify_silver_changed(session, [SilverChange("signals", "sentinel")])


async def gold_count(owner: Sessions) -> int:
    async with owner() as session:
        found = await session.scalar(
            select(func.count())
            .select_from(db.GoldRecord)
            .where(db.GoldRecord.capability == Capability.DETECTION)
        )
    return int(found or 0)


async def caught_up(owner: Sessions, world: World, count: int) -> None:
    """Wait for ``count`` Gold records, then refresh the statistics autovacuum keeps: right
    after a bulk load they are stale, and the measurement's own lookup (``VISIBLE``) would
    then filter every Gold record. The runtime's statements do not depend on them
    (NB-035)."""
    deadline = time.monotonic() + 600
    while await gold_count(owner) < count:
        if time.monotonic() > deadline:
            raise AssertionError("the Gold never caught up")
        await asyncio.sleep(0.5)
    await until(lambda: bool(world.results) and not world.results[-1].more, 60)
    async with owner() as session, session.begin():
        await session.execute(text("ANALYZE silver_records, gold_records"))
    await asyncio.sleep(0.5)


async def lag(owner: Sessions, sessions: Sessions, source: str, n: int) -> float:
    key = json.dumps(["sentinel", f"{source}-{n}"], separators=(",", ":"))
    found = writer(source)
    prepared, refused = found.prepare_all(
        [RecordWrite("silver.signals", record(source, n), observed_at=observed(n))]
    )
    assert not refused
    async with sessions() as session, session.begin():
        await found.write(session, prepared)
        await notify_silver_changed(session, [SilverChange("signals", source)])
    committed = time.monotonic()
    async with owner() as reader:
        while time.monotonic() < committed + 10:
            if (await reader.execute(VISIBLE, {"key": key})).first() is not None:
                return (time.monotonic() - committed) * 1000
            await reader.rollback()
            await asyncio.sleep(0.002)
    raise AssertionError("the Gold alert never came")


async def one_source(owner: Sessions, sessions: Sessions, start: int) -> list[float]:
    samples: list[float] = []
    for index in range(SAMPLES):
        samples.append(await lag(owner, sessions, "sentinel", start + index))
        await asyncio.sleep(0.4)
    return samples


async def nine_sources(owner: Sessions, sessions: Sessions, start: int) -> list[float]:
    """Polls of 5 s: each home source commits once at a random point of the poll."""
    rng = random.Random(start)  # noqa: S311 - a fixed sequence of moments per attempt
    pending: list[asyncio.Task[float]] = []
    polls = math.ceil(SAMPLES / len(SOURCES))
    for poll in range(polls):
        moments = sorted((rng.uniform(0.0, 5.0), s) for s in SOURCES)
        began = time.monotonic()
        for at, source in moments:
            await asyncio.sleep(max(0.0, began + at - time.monotonic()))
            n = start + poll * len(SOURCES) + SOURCES.index(source)
            pending.append(asyncio.create_task(lag(owner, sessions, source, n)))
        await asyncio.sleep(max(0.0, began + 5.0 - time.monotonic()))
    return list(await asyncio.gather(*pending))


MeasureFn = Callable[[int], Awaitable[list[float]]]


async def best(measure: MeasureFn, label: str, world: World, base: int) -> float:
    measured = math.inf
    for attempt in range(ATTEMPTS):
        seen = len(world.results)
        samples = await measure(base + 10_000 * attempt)
        found = p95(samples)
        measured = min(measured, found)
        ticks = [r for r in world.results[seen:] if r.status is GoldTickStatus.WRITTEN]
        read = max((r.records_read for r in ticks), default=0)
        print(  # noqa: T201 - the benchmark reports its measurement
            f"gold lag {label}: p95 {found:.1f} ms, median {sorted(samples)[len(samples) // 2]:.1f}"
            f" ms, max {max(samples):.1f} ms, ticks {len(ticks)}, most records a tick {read}"
        )
        if measured <= BUDGET_MS:
            break
    return measured


async def start(worlds: Worlds) -> World:
    return await worlds.start(
        StaticNotebooks(gold=[gold_notebook(read="changes")]),
        settings=GoldSettings(debounce_ms=200, poll_seconds=0.2),
    )


async def test_the_cost_follows_the_changes_not_the_store(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    await fill(sessions, 0, SMALL)
    world = await start(worlds)
    await caught_up(owner, world, SMALL)
    small = await best(
        lambda base: one_source(owner, sessions, base),
        f"one source, {SMALL} stored",
        world,
        1_000_000,
    )
    await fill(sessions, SMALL, LARGE)
    await caught_up(owner, world, LARGE)
    large = await best(
        lambda base: one_source(owner, sessions, base),
        f"one source, {LARGE} stored",
        world,
        2_000_000,
    )
    assert small <= BUDGET_MS
    assert large <= BUDGET_MS
    assert large <= small * 1.5 + 25, (small, large)


async def test_nine_sources_in_one_poll_over_50000_stored_records(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    await fill(sessions, 0, LARGE)
    world = await start(worlds)
    await caught_up(owner, world, LARGE)
    measured = await best(
        lambda base: nine_sources(owner, sessions, base),
        f"nine sources, {LARGE} stored",
        world,
        3_000_000,
    )
    assert measured <= BUDGET_MS
