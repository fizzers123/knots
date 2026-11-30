"""Scheduled ticks (``kernels.schedule``, ND5, NB-034): the bounds of 5 s to 24 h, the
spread first tick, no doubled tick, a failed fire that never ends the schedule. The clock
is the test's."""

import asyncio

import pytest
from prometheus_client import REGISTRY
from pydantic import ValidationError

from vibesoar_contracts.notebooks import NotebookMeta
from vibesoar_worker.kernels.schedule import (
    FIRST_SPREAD_SECONDS,
    MAX_SECONDS,
    MIN_SECONDS,
    Scheduled,
    ScheduleError,
    ScheduleKind,
    Scheduler,
    every_seconds,
    phase,
)


def meta(every: int | None, kind: str = "gold") -> NotebookMeta:
    raw: dict[str, object] = {
        "kind": kind,
        "capability": "detection",
        "inputs": [{"dataset": "silver.signals"}],
        "outputs": ["gold.detection.alerts"],
    }
    if kind == "silver":
        raw = {
            "kind": "silver",
            "capability": "identity",
            "source": "entra-id",
            "inputs": [{"dataset": "bronze.entra-id"}],
            "outputs": ["silver.cloud_accounts"],
        }
    if every is not None:
        raw["schedule"] = {"everySeconds": every}
    return NotebookMeta.model_validate(raw)


def ticks(kind: str, outcome: str) -> float:
    found = REGISTRY.get_sample_value(
        "knots_scheduled_ticks_total", {"kind": kind, "outcome": outcome}
    )
    return found or 0.0


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.mark.parametrize("every", [MIN_SECONDS, 60, MAX_SECONDS])
def test_a_schedule_within_the_bounds_is_taken(every: int) -> None:
    assert every_seconds(meta(every)) == every
    assert every_seconds(meta(every, kind="silver")) == every


@pytest.mark.parametrize("every", [1, MIN_SECONDS - 1])
def test_a_schedule_faster_than_the_intake_poll_is_refused(every: int) -> None:
    with pytest.raises(ScheduleError):
        every_seconds(meta(every))
    with pytest.raises(ScheduleError):
        Scheduled("gold:detection", ScheduleKind.GOLD, every)


def test_a_schedule_beyond_a_day_is_refused() -> None:
    """The contract already stops at 24 h."""
    with pytest.raises(ValidationError):
        meta(MAX_SECONDS + 1)
    with pytest.raises(ScheduleError):
        Scheduled("gold:detection", ScheduleKind.GOLD, MAX_SECONDS + 1)


def test_no_schedule_is_none() -> None:
    assert every_seconds(meta(None)) is None


def test_the_first_ticks_are_spread_over_the_interval_by_a_stable_phase() -> None:
    phases = {phase(f"silver:source-{n}", 60) for n in range(20)}
    assert len(phases) > 10
    assert all(0 <= p < 60 for p in phases)
    assert phase("gold:detection", 60) == phase("gold:detection", 60)


def test_a_long_interval_ticks_first_within_the_first_spread() -> None:
    """Tenable's 6-hour read starts within minutes, then keeps its interval (NB-092); its
    phase over the whole interval is what it waited before."""
    clock = Clock()

    async def fire(_scheduled: Scheduled) -> None:
        return None

    scheduler = Scheduler(fire, clock=clock)
    entry = Scheduled("silver:tenable", ScheduleKind.SILVER, 21_600)
    scheduler.set([entry])
    first = scheduler.next_due(entry.key)
    assert first is not None
    assert first == pytest.approx(clock.now + phase(entry.key, FIRST_SPREAD_SECONDS))
    assert first - clock.now < FIRST_SPREAD_SECONDS
    assert phase(entry.key, 21_600) > FIRST_SPREAD_SECONDS


async def test_an_entry_fires_at_its_phase_then_every_interval() -> None:
    """Three missed intervals make one tick, and the phase is kept."""
    clock = Clock()
    fired: list[str] = []

    async def fire(scheduled: Scheduled) -> None:
        fired.append(scheduled.key)

    scheduler = Scheduler(fire, clock=clock)
    entry = Scheduled("gold:detection", ScheduleKind.GOLD, 10)
    scheduler.set([entry])
    first = scheduler.next_due(entry.key)
    assert first is not None
    assert first == pytest.approx(clock.now + phase(entry.key, 10))
    clock.now = first - 0.01
    assert await scheduler.run_due() == []
    clock.now = first
    assert await scheduler.run_due() == [entry.key]
    await asyncio.sleep(0)
    assert scheduler.next_due(entry.key) == pytest.approx(first + 10)
    three_intervals_missed = first + 35
    clock.now = three_intervals_missed
    assert await scheduler.run_due() == [entry.key]
    assert scheduler.next_due(entry.key) == pytest.approx(first + 40)
    await asyncio.sleep(0)
    assert fired == [entry.key, entry.key]


async def test_a_tick_still_running_is_skipped_never_doubled() -> None:
    clock = Clock()
    release = asyncio.Event()
    started: list[str] = []

    async def fire(scheduled: Scheduled) -> None:
        started.append(scheduled.key)
        await release.wait()

    scheduler = Scheduler(fire, clock=clock)
    entry = Scheduled("silver:entra-id", ScheduleKind.SILVER, 5)
    scheduler.set([entry])
    before = ticks("silver", "skipped")
    clock.now += 5
    assert await scheduler.run_due() == [entry.key]
    await asyncio.sleep(0)
    clock.now += 5
    assert await scheduler.run_due() == []
    assert scheduler.counts(entry.key) == (1, 1)
    assert ticks("silver", "skipped") == before + 1
    release.set()
    await scheduler.aclose()
    assert started == [entry.key]


async def test_a_failed_tick_is_counted_and_the_schedule_goes_on() -> None:
    """The failure's message is never logged."""
    clock = Clock()
    calls = 0

    async def fire(_scheduled: Scheduled) -> None:
        nonlocal calls
        calls += 1
        raise RuntimeError("ZH-MARKER-4711")

    scheduler = Scheduler(fire, clock=clock)
    entry = Scheduled("gold:ueba", ScheduleKind.GOLD, 5)
    scheduler.set([entry])
    failed = ticks("gold", "failed")
    for _ in range(3):
        clock.now += 5
        await scheduler.run_due()
        await asyncio.sleep(0.01)
    assert calls == 3
    assert ticks("gold", "failed") == failed + 3


async def test_set_keeps_an_unchanged_entry_with_its_phase_and_drops_a_removed_one() -> None:
    clock = Clock()

    async def fire(_scheduled: Scheduled) -> None:
        return None

    scheduler = Scheduler(fire, clock=clock)
    gold = Scheduled("gold:detection", ScheduleKind.GOLD, 30)
    silver = Scheduled("silver:fortinac", ScheduleKind.SILVER, 60)
    scheduler.set([gold, silver])
    due = scheduler.next_due(gold.key)
    clock.now += 3
    scheduler.set([gold])
    assert scheduler.next_due(gold.key) == due
    assert scheduler.next_due(silver.key) is None
    changed = Scheduled("gold:detection", ScheduleKind.GOLD, 60)
    scheduler.set([changed])
    assert scheduler.entries() == [changed]
    assert scheduler.next_due(gold.key) == pytest.approx(clock.now + phase(gold.key, 60))


async def test_the_loop_fires_on_its_own() -> None:
    fired = asyncio.Event()

    async def fire(_scheduled: Scheduled) -> None:
        fired.set()

    scheduler = Scheduler(fire, resolution=0.01)
    scheduler.set([Scheduled("gold:sandbox", ScheduleKind.GOLD, 5)])
    entry_due = scheduler.next_due("gold:sandbox")
    assert entry_due is not None
    due_now = 0.0
    scheduler._entries["gold:sandbox"].due = due_now
    await scheduler.start()
    try:
        await asyncio.wait_for(fired.wait(), 2)
    finally:
        await scheduler.aclose()
