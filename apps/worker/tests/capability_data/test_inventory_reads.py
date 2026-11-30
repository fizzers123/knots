"""BD-016: with Detection on ``gold`` the scheduled read of Defender for Endpoint (the
shipped ``silver-defender-endpoint.ipynb``, every 900 s) sends no ``GET /machines``.

Detection's shipped Gold reads only what an ``events`` read makes of the source
(``silver.endpoint_alerts`` and ``silver.events``); the machines (``silver.inventory``,
``silver.endpoint_devices``, ``silver.endpoint_machines``) are read by UEBA's Gold only. Until
BD-016 the schedule sent its ``inventory`` tick whenever any consumer of the source was on
``gold``: 4 ``GET /machines`` an hour (one page each on the demo world) that nothing read.
Now the inventory tick goes out only while a consumer that reads an inventory dataset of the
source (directly or through another capability's Gold) is on ``gold`` or opted in.

The requests are counted at the broker: a stand-in port behind the intake's real
``CountingPort`` records the request names of each caller (as in ``test_covered_events``).
The shipped Bronze notebook runs in a real sandboxed kernel; the gate is the runtime's own
(``capability_switches``). Synthetic data only."""

import asyncio
import contextlib
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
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
    GoldNotebook,
    SilverSchedule,
    StaticNotebooks,
)
from vibesoar_worker.capability_data.runtime import (
    EVENTS_DATASETS,
    consumers_of,
    last_read,
    record_read,
)
from vibesoar_worker.kernels.accounting import CountingPort
from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.kernels.tick import Fetched, JsonObject, TickPort, TickRequest, TickStatus

from .conftest import Sessions, needs_sandbox
from .support import World, Worlds, until

ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
SOURCE: Final = "defender-endpoint"
KERNEL: Final = f"intake:{SOURCE}"
POLL_WINDOW: Final = timedelta(minutes=120)
"""Detection's poll window (``DetectionSettings.lookback_minutes``)."""
JUSTIFICATION: Final = "BD-016: Detection reads Gold, the machines are not read for it"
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
            "data": {"id": "bd016-synthetic"},
            "record": None,
        }
        return Fetched([item])


def requests(caller: str) -> list[str]:
    return [name for who, name in BrokerPort.calls if who == caller]


def metric(name: str, labels: dict[str, str]) -> float:
    return REGISTRY.get_sample_value(name, labels) or 0.0


def succeeded() -> float:
    return metric("knots_scheduled_reads_total", {"source": SOURCE, "outcome": "succeeded"})


def skipped() -> float:
    return metric("knots_scheduled_inventory_skipped_total", {"source": SOURCE})


@pytest.fixture(autouse=True)
def _reset() -> None:
    BrokerPort.calls = []


async def _switch(owner: Sessions, capabilities: Sequence[Capability]) -> None:
    """Each capability switched to ``gold`` with a passing run and its own record, switched
    now, after any earlier test's rollback."""
    now = datetime.now(UTC)
    for capability in capabilities:
        run_id = uuid.uuid4()
        async with owner() as session, session.begin():
            session.add(
                db.GoldEquivalenceRunRow(
                    id=run_id,
                    capability=capability,
                    gold_version=1,
                    requested_by="admin1",
                    justification=JUSTIFICATION,
                    started_at=now - timedelta(minutes=2),
                    ended_at=now - timedelta(minutes=1),
                    status=EquivalenceRunStatus.PASSED,
                    consumers=["bd016"],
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
                    capability=capability,
                    mode=CapabilitySwitchMode.GOLD,
                    gold_version=1,
                    equivalence_run_id=run_id,
                    justification=JUSTIFICATION,
                    switched_by="admin2",
                    switched_at=datetime.now(UTC),
                ),
            )


async def _rollback(owner: Sessions, capabilities: Sequence[Capability]) -> None:
    async with owner() as session, session.begin():
        for capability in capabilities:
            session.add(
                db.CapabilitySwitchRow(
                    id=uuid.uuid4(),
                    capability=capability,
                    mode=CapabilitySwitchMode.LEGACY,
                    justification=JUSTIFICATION,
                    switched_by="admin2",
                    switched_at=datetime.now(UTC),
                )
            )
        await session.execute(delete(db.ScheduledRead))


@pytest.fixture
async def detection_on_gold(owner: Sessions) -> AsyncIterator[None]:
    async with owner() as session, session.begin():
        await session.execute(delete(db.ScheduledRead))
    await _switch(owner, [Capability.DETECTION])
    yield
    await _rollback(owner, [Capability.DETECTION])


@pytest.fixture
async def detection_and_ueba_on_gold(owner: Sessions) -> AsyncIterator[None]:
    both = [Capability.DETECTION, Capability.UEBA]
    async with owner() as session, session.begin():
        await session.execute(delete(db.ScheduledRead))
    await _switch(owner, both)
    yield
    await _rollback(owner, both)


async def _shipped() -> tuple[list[GoldNotebook], SilverSchedule]:
    loaded = await BaselineNotebooks(CAPABILITIES).load()
    [schedule] = [s for s in loaded.silver if s.source == SOURCE]
    assert schedule.every_seconds == 900
    return list(loaded.gold), schedule


async def _world(
    worlds: Worlds, sessions: Sessions, capabilities: set[Capability]
) -> tuple[World, SilverSchedule]:
    """The shipped schedule of the source and the shipped Gold notebooks of
    ``capabilities`` on a kernel host whose port factory counts like PROD's; the source
    read once 15 minutes ago (its first read is the 30 day backfill)."""
    gold, schedule = await _shipped()
    mine = [g for g in gold if g.capability in capabilities]
    assert {g.capability for g in mine} == capabilities
    started = datetime.now(UTC) - timedelta(seconds=schedule.every_seconds)
    await record_read(sessions, schedule, started, None, started)
    world = await worlds.start(
        StaticNotebooks(gold=mine, silver=[schedule]),
        inner=lambda _spec, _request: CountingPort(BrokerPort(SCHEDULE)),
        extra=[INTAKE],
    )
    await until(lambda: KERNEL in world.host.held())
    return world, schedule


class Poll:
    """Detection's poll of the source: an ``events`` tick from ``now - 120 min`` through
    the intake's ``CountingPort``, again and again until stopped."""

    def __init__(self, world: World) -> None:
        self.world = world
        self.done = 0
        self._task: asyncio.Task[None] | None = None

    async def _run(self) -> None:
        while True:
            since = (datetime.now(UTC) - POLL_WINDOW).isoformat()
            request = TickRequest(TickOperation.EVENTS, since=since)
            port = CountingPort(BrokerPort(POLL))
            outcome = await self.world.host.tick(KERNEL, request, port=port)
            assert outcome.status is TickStatus.DONE
            self.done += 1
            await asyncio.sleep(0.05)

    def start(self) -> None:
        self._task = asyncio.create_task(self._run())

    async def ticked(self) -> None:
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


async def _intervals(
    world: World,
    schedule: SilverSchedule,
    count: int,
    before: Callable[[], Awaitable[None]] = _nothing,
) -> None:
    """Move the scheduler's clock over ``count`` intervals, one scheduled read each. The
    first second moves past any phase, together with the first interval."""
    world.clock.offset += 1
    for _ in range(count):
        await before()
        seen = succeeded()
        world.clock.offset += schedule.every_seconds
        await until(lambda: succeeded() > seen)  # noqa: B023 - awaited in this iteration


@needs_sandbox
async def test_with_detection_on_gold_the_schedule_sends_no_machines_read(
    worlds: Worlds, sessions: Sessions, owner: Sessions, detection_on_gold: None
) -> None:
    """The acceptance test: no machines read for Detection's Gold. Fails on main: every
    scheduled read sent ``machines`` (4 an hour) although Detection's Gold reads no
    inventory dataset of the source. Detection's poll covers the events tick (NB-034b), so
    the schedule sends nothing at all."""
    del detection_on_gold
    world, schedule = await _world(worlds, sessions, {Capability.DETECTION})
    poll = Poll(world)
    poll.start()
    try:
        await poll.ticked()
        before = skipped()
        await _intervals(world, schedule, 3, poll.ticked)
    finally:
        await poll.stop()
    assert requests(SCHEDULE) == []
    assert set(requests(POLL)) == {"alerts"}
    assert skipped() == before + 3
    found = await last_read(owner, SOURCE)
    assert found is not None
    assert (found.status, found.code) == ("succeeded", None)


@needs_sandbox
async def test_with_detection_on_gold_and_no_poll_only_the_alerts_are_read(
    worlds: Worlds, sessions: Sessions, owner: Sessions, detection_on_gold: None
) -> None:
    """Without a PROD caller of the alerts the schedule still reads them every interval
    (Detection's Gold needs them), and still no machines."""
    del detection_on_gold
    world, schedule = await _world(worlds, sessions, {Capability.DETECTION})
    await _intervals(world, schedule, 2)
    assert requests(SCHEDULE) == ["alerts", "alerts"]
    found = await last_read(owner, SOURCE)
    assert found is not None
    assert (found.status, found.code) == ("succeeded", None)
    assert found.cursor_at == found.started_at


@needs_sandbox
async def test_with_ueba_also_on_gold_the_machines_are_read_every_interval(
    worlds: Worlds, sessions: Sessions, detection_and_ueba_on_gold: None
) -> None:
    """UEBA's Gold reads ``silver.endpoint_machines``: the device inventory's own schedule
    goes out as before, once per interval."""
    del detection_and_ueba_on_gold
    world, schedule = await _world(
        worlds, sessions, {Capability.DETECTION, Capability.UEBA, Capability.IDENTITY}
    )
    before = skipped()
    await _intervals(world, schedule, 2)
    assert requests(SCHEDULE) == ["machines", "alerts", "machines", "alerts"]
    assert skipped() == before


async def test_every_consumer_of_defender_for_endpoint_opens_its_events_read() -> None:
    gold, _ = await _shipped()
    assert consumers_of(SOURCE, gold) == {Capability.DETECTION, Capability.UEBA}


async def test_only_readers_of_an_inventory_dataset_need_the_inventory_read() -> None:
    """Detection reads Defender for Endpoint's alerts and events only; UEBA its machines."""
    gold, _ = await _shipped()
    assert consumers_of(SOURCE, gold, inventory=True) == {Capability.UEBA}


async def test_entra_ids_inventory_is_read_for_identity_and_ueba_never_for_detection() -> None:
    """Detection reads Entra ID's events only; Identity its accounts and inventory, and UEBA
    through Identity's Gold."""
    gold, _ = await _shipped()
    assert consumers_of("entra-id", gold, inventory=True) == {
        Capability.IDENTITY,
        Capability.UEBA,
    }


async def test_every_other_scheduled_source_has_the_same_inventory_consumers_as_before() -> None:
    gold, _ = await _shipped()
    for source in ("active-directory", "fortigate", "anyrun", "servicenow-cmdb", "tenable"):
        assert consumers_of(source, gold, inventory=True) == consumers_of(source, gold), source


def test_the_events_datasets_are_what_an_events_read_makes() -> None:
    """The generic events, Defender for Endpoint's alerts and a TAXII collection's CTI rows
    (AN-032), nothing an inventory read makes."""
    assert (
        frozenset(
            {"events", "endpoint_alerts", "endpoint_threats", "cti_indicators", "cti_reports"}
        )
        == EVENTS_DATASETS
    )
