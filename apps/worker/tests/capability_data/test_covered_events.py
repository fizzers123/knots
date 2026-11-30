"""NB-034b: with UEBA on ``gold`` the scheduled read of Defender for Endpoint (the shipped
``silver-defender-endpoint.ipynb``, every 900 s) sends no product request beyond what the
source's own schedules make. Detection's poll reads the alerts every 2 s with a 120 minute
window (``detection.service``, ``lookback_minutes``); the schedule still reads the machines
(no other caller once UEBA reads Gold), but its ``events`` tick is covered by the poll.

The requests are counted at the broker: a stand-in port behind the intake's real
``CountingPort`` (as ``connectors.notebooks`` wraps every PROD intake tick) records the
request names of each caller. The shipped Bronze notebook of the source runs in a real
sandboxed kernel; the gate is the runtime's own (``capability_switches``). Synthetic data
only."""

import asyncio
import contextlib
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
from knots.protocol import TickOperation
from prometheus_client import REGISTRY
from sqlalchemy import delete

from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import CapabilitySwitchMode, EquivalenceRunStatus
from vibesoar_db import capability_switches as switches
from vibesoar_db import models as db
from vibesoar_worker.capability_data.catalog import (
    BaselineNotebooks,
    SilverSchedule,
    StaticNotebooks,
)
from vibesoar_worker.capability_data.runtime import (
    EventsRead,
    covers,
    last_read,
    prod_events_read,
    record_read,
)
from vibesoar_worker.kernels.accounting import CountingPort
from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.kernels.tick import (
    Fetched,
    JsonObject,
    TickOutcome,
    TickPort,
    TickRequest,
    TickStatus,
)

from .conftest import Sessions, needs_sandbox, notebook_bytes
from .support import World, Worlds, until

ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
SOURCE: Final = "defender-endpoint"
KERNEL: Final = f"intake:{SOURCE}"
POLL_WINDOW: Final = timedelta(minutes=120)
"""Detection's poll window (``DetectionSettings.lookback_minutes``)."""
JUSTIFICATION: Final = "NB-034b: UEBA reads Gold, Defender alerts are read once"
INTAKE: Final = KernelSpec(
    notebook_id="detection/bronze-defender-endpoint",
    version=1,
    notebook=(CAPABILITIES / "detection" / "bronze/bronze-defender-endpoint.ipynb").read_bytes(),
)
SCHEDULE: Final = "schedule"
POLL: Final = "poll"


class BrokerPort(TickPort):
    """A broker stand-in: records each request name with the caller it came from and
    answers one synthetic sealed item."""

    calls: list[tuple[str, str]] = []  # noqa: RUF012 - one list per test (``_reset``)

    def __init__(self, caller: str) -> None:
        self.caller = caller

    async def fetch(self, name: str, params: JsonObject) -> Fetched:
        del params
        BrokerPort.calls.append((self.caller, name))
        item: JsonObject = {
            "id": str(uuid.uuid4()),
            "sha256": "0" * 64,
            "request": name,
            "data": {"id": "nb034b-synthetic"},
            "record": None,
        }
        return Fetched([item])


def requests(caller: str) -> list[str]:
    return [name for who, name in BrokerPort.calls if who == caller]


def metric(name: str, labels: dict[str, str]) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


def succeeded() -> float:
    return metric("knots_scheduled_reads_total", {"source": SOURCE, "outcome": "succeeded"})


def covered() -> float:
    return metric("knots_scheduled_events_covered_total", {"source": SOURCE})


@pytest.fixture(autouse=True)
def _reset() -> None:
    BrokerPort.calls = []


@pytest.fixture
async def ueba_on_gold(owner: Sessions) -> AsyncIterator[None]:
    """UEBA switched to ``gold`` (the latest ``capability_switches`` row), the source read
    once 15 minutes ago as on the demo world (its first read is the 30 day backfill);
    afterwards the rollback (append-only) and no ``scheduled_reads`` row. The switch is
    the API's: the row and its own record (NB-080, ``vibesoar_db.capability_switches``),
    switched now, after any earlier test's rollback."""
    now = datetime.now(UTC)
    run_id = uuid.uuid4()
    async with owner() as session, session.begin():
        await session.execute(delete(db.ScheduledRead))
        session.add(
            db.GoldEquivalenceRunRow(
                id=run_id,
                capability=Capability.UEBA,
                gold_version=1,
                requested_by="admin1",
                justification=JUSTIFICATION,
                started_at=now - timedelta(minutes=2),
                ended_at=now - timedelta(minutes=1),
                status=EquivalenceRunStatus.PASSED,
                consumers=["ueba-observations"],
                compared=1,
                differing=0,
                differing_consumers=[],
            )
        )
        await session.flush()
        await switches.add_recorded(
            session,
            db.CapabilitySwitchRow(
                id=uuid.uuid4(),
                capability=Capability.UEBA,
                mode=CapabilitySwitchMode.GOLD,
                gold_version=1,
                equivalence_run_id=run_id,
                justification=JUSTIFICATION,
                switched_by="admin2",
                switched_at=datetime.now(UTC),
            ),
        )
    yield
    async with owner() as session, session.begin():
        session.add(
            db.CapabilitySwitchRow(
                id=uuid.uuid4(),
                capability=Capability.UEBA,
                mode=CapabilitySwitchMode.LEGACY,
                justification=JUSTIFICATION,
                switched_by="admin2",
                switched_at=datetime.now(UTC),
            )
        )
        await session.execute(delete(db.ScheduledRead))


async def _world(worlds: Worlds, sessions: Sessions) -> tuple[World, SilverSchedule]:
    """The shipped schedule of the source and UEBA's shipped Gold notebook (the consumer
    that opens the read) on a kernel host whose port factory counts like PROD's
    (``counting(runtime.port)``)."""
    loaded = await BaselineNotebooks(CAPABILITIES).load()
    [schedule] = [s for s in loaded.silver if s.source == SOURCE]
    assert schedule.every_seconds == 900
    gold = [g for g in loaded.gold if g.capability is Capability.UEBA]
    assert len(gold) == 1
    started = datetime.now(UTC) - timedelta(seconds=schedule.every_seconds)
    await record_read(sessions, schedule, started, None, started)
    world = await worlds.start(
        StaticNotebooks(gold=gold, silver=[schedule]),
        inner=lambda _spec, _request: CountingPort(BrokerPort(SCHEDULE)),
        extra=[INTAKE],
    )
    await until(lambda: KERNEL in world.host.held())
    return world, schedule


class Poll:
    """Detection's poll of the source: an ``events`` tick from ``now - 120 min`` through
    the intake's ``CountingPort`` (or, ``counted=False``, a port that is not, as a canary's
    testing tick), again and again until stopped."""

    def __init__(self, world: World, *, counted: bool = True) -> None:
        self.world = world
        self.counted = counted
        self.done = 0
        self._task: asyncio.Task[None] | None = None

    def _port(self) -> TickPort:
        port = BrokerPort(POLL)
        return CountingPort(port) if self.counted else port

    async def _run(self) -> None:
        while True:
            since = (datetime.now(UTC) - POLL_WINDOW).isoformat()
            request = TickRequest(TickOperation.EVENTS, since=since)
            outcome = await self.world.host.tick(KERNEL, request, port=self._port())
            assert outcome.status is TickStatus.DONE
            self.done += 1
            await asyncio.sleep(0.05)

    def start(self) -> None:
        self._task = asyncio.create_task(self._run())

    async def ticked(self) -> None:
        """Wait for one more poll tick than now."""
        seen = self.done
        await until(lambda: self.done > seen)

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task


async def _nothing() -> None:
    return None


def _more_reads(seen: float) -> Callable[[], bool]:
    return lambda: succeeded() > seen


async def _intervals(
    world: World,
    schedule: SilverSchedule,
    count: int,
    before: Callable[[], Awaitable[None]] = _nothing,
) -> None:
    """Move the scheduler's clock over ``count`` intervals, one scheduled read each;
    ``before`` runs ahead of each (a poll tick newer than the cursor). The first second
    moves past any phase, together with the first interval."""
    world.clock.offset += 1
    for _ in range(count):
        await before()
        world.clock.offset += schedule.every_seconds
        await until(_more_reads(succeeded()))


@needs_sandbox
async def test_with_ueba_on_gold_the_alerts_are_read_only_by_the_poll(
    worlds: Worlds, sessions: Sessions, owner: Sessions, ueba_on_gold: None
) -> None:
    """The acceptance test: no extra product request with UEBA on gold. Fails on main:
    every scheduled read also sent ``alerts`` (once more every 15 min).

    The schedule's own requests are the machines, once per interval, and no alerts; every
    alerts request is the poll's own, one per poll tick (and the one cut by the stop). The
    cursor moved with the poll's reads, never past the newest one."""
    del ueba_on_gold
    world, schedule = await _world(worlds, sessions)
    seeded = await last_read(owner, SOURCE)
    assert seeded is not None
    poll = Poll(world)
    poll.start()
    try:
        await poll.ticked()
        skipped = covered()
        await _intervals(world, schedule, 3, poll.ticked)
    finally:
        await poll.stop()
    assert requests(SCHEDULE) == ["machines"] * 3
    assert set(requests(POLL)) == {"alerts"}
    assert poll.done <= len(requests(POLL)) <= poll.done + 1
    assert covered() == skipped + 3
    found = await last_read(owner, SOURCE)
    assert found is not None
    assert (found.status, found.code) == ("succeeded", None)
    latest = world.runtime.events_read(SOURCE)
    assert latest is not None
    assert found.cursor_at is not None
    assert seeded.cursor_at is not None
    assert seeded.cursor_at < found.cursor_at <= latest.started_at


@needs_sandbox
@pytest.mark.parametrize("caller", ["none", "testing"])
async def test_without_a_prod_caller_the_schedule_reads_its_events_every_interval(
    worlds: Worlds, sessions: Sessions, owner: Sessions, ueba_on_gold: None, caller: str
) -> None:
    """No caller of the source's events (Entra ID, Active Directory, FortiGate on the demo
    world), or only one whose tick is not a counted PROD read (a canary's testing tick):
    the schedule's own events tick goes out every interval, and its own counted read never
    covers the next one."""
    del ueba_on_gold
    world, schedule = await _world(worlds, sessions)
    poll = Poll(world, counted=False)
    if caller == "testing":
        poll.start()
    try:
        if caller == "testing":
            await poll.ticked()
        skipped = covered()
        await _intervals(world, schedule, 2, poll.ticked if caller == "testing" else _nothing)
    finally:
        await poll.stop()
    assert requests(SCHEDULE) == ["machines", "alerts", "machines", "alerts"]
    assert covered() == skipped
    found = await last_read(owner, SOURCE)
    assert found is not None
    assert found.status == "succeeded"


NOW: Final = datetime(2026, 11, 11, 9, 0, tzinfo=UTC)
GOLD_SPEC: Final = KernelSpec(
    notebook_id="ueba/gold",
    version=1,
    notebook=notebook_bytes({"kind": "gold", "capability": "ueba", "inputs": [], "outputs": []}),
)


def _outcome(**port: object) -> TickOutcome:
    summary: JsonObject = {"accounting": {"fetches": 1, "items": 1}}
    for key, value in port.items():
        if value is None:
            summary.pop(key, None)
        elif isinstance(value, bool | int | str | dict):
            summary[key] = value
    return TickOutcome(KERNEL, TickStatus.DONE, seconds=2.0, port=summary)


EVENTS: Final = TickRequest(TickOperation.EVENTS, since=(NOW - POLL_WINDOW).isoformat())


def test_a_counted_events_tick_that_ran_through_is_a_prod_read() -> None:
    found = prod_events_read(INTAKE, EVENTS, _outcome(), NOW)
    assert found == EventsRead(started_at=NOW - timedelta(seconds=2), since=NOW - POLL_WINDOW)


def test_only_an_events_tick_of_an_intake_kernel_is_a_prod_read() -> None:
    inventory = TickRequest(TickOperation.INVENTORY)
    assert prod_events_read(INTAKE, inventory, _outcome(), NOW) is None
    assert prod_events_read(GOLD_SPEC, EVENTS, _outcome(), NOW) is None


def test_a_canary_testing_tick_whose_port_does_not_count_is_no_prod_read() -> None:
    assert prod_events_read(INTAKE, EVENTS, _outcome(accounting=None), NOW) is None


def test_no_fetch_a_cut_answer_a_failed_tick_or_a_proposed_cursor_is_no_prod_read() -> None:
    nothing: JsonObject = {"fetches": 0, "items": 0}
    assert prod_events_read(INTAKE, EVENTS, _outcome(accounting=nothing), NOW) is None
    assert prod_events_read(INTAKE, EVENTS, _outcome(truncated=True), NOW) is None
    failed = TickOutcome(KERNEL, TickStatus.FAILED, port=_outcome().port)
    assert prod_events_read(INTAKE, EVENTS, failed, NOW) is None
    advanced = TickOutcome(KERNEL, TickStatus.DONE, advanced=NOW.isoformat(), port=_outcome().port)
    assert prod_events_read(INTAKE, EVENTS, advanced, NOW) is None


def test_an_events_tick_whose_since_is_not_an_aware_time_is_no_prod_read() -> None:
    naive = TickRequest(TickOperation.EVENTS, since="2026-11-11T08:00:00")
    assert prod_events_read(INTAKE, naive, _outcome(), NOW) is None


POLL_READ: Final = EventsRead(started_at=NOW - timedelta(seconds=2), since=NOW - POLL_WINDOW)
CURSOR: Final = NOW - timedelta(seconds=900)
SINCE: Final = CURSOR - timedelta(seconds=300)


def test_a_read_covers_a_window_it_contains_after_the_cursor_within_one_interval() -> None:
    assert covers(POLL_READ, since=SINCE, cursor=CURSOR, started=NOW, every_seconds=900)


def test_the_polls_120_minutes_do_not_cover_the_first_read_of_30_days() -> None:
    read = POLL_READ
    first = NOW - timedelta(days=30)
    assert not covers(
        read, since=first - timedelta(seconds=300), cursor=first, started=NOW, every_seconds=900
    )


def test_a_read_that_started_at_or_before_the_cursor_covers_nothing() -> None:
    read, since = POLL_READ, SINCE
    assert not covers(read, since=since, cursor=read.started_at, started=NOW, every_seconds=900)


def test_a_caller_that_stopped_more_than_an_interval_ago_no_longer_covers() -> None:
    read, since, cursor = POLL_READ, SINCE, CURSOR
    later = NOW + timedelta(seconds=901)
    assert not covers(read, since=since, cursor=cursor, started=later, every_seconds=900)
