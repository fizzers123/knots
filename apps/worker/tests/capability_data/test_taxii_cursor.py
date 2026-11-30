"""AN-062: the scheduled read of ``taxii-cti`` resumes from the server's cursor.

End to end on a real sandboxed kernel: the shipped ``bronze-taxii-cti`` notebook, the
worker's port and broker, the mock world's TAXII 2.1 server in process (ten minutes behind
the worker's clock), the Gold runtime's schedule and ``scheduled_reads`` on a scratch
database. ``added_after`` is the stored cursor less the 300 s overlap; the cursor is the
server's ``X-TAXII-Date-Added-Last``, only moves forward, and stays where it was when a
read fails or no header moved it. ``too_many_pages`` fails every run visibly: the
scheduled read, the source's health and the CTI read's record (``cti_reads``, the
``cti.ingested`` audit record) carry it each time."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
from prometheus_client import REGISTRY
from sqlalchemy import delete, select

from vibesoar_db import models as db
from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_policy.config.connectors.compiler import compile_connectors
from vibesoar_worker.capability_data.catalog import GoldNotebook, SilverSchedule, StaticNotebooks
from vibesoar_worker.capability_data.runtime import (
    ScheduledReadSettings,
    last_read,
    record_read,
    source_degraded,
)
from vibesoar_worker.cti_indicators import silver_parameters
from vibesoar_worker.kernels.tick import TickOutcome

from .conftest import Sessions, needs_sandbox, notebook_bytes
from .support import World, Worlds, until
from .taxii_server import (
    AHEAD,
    ROOT,
    MemorySink,
    TaxiiWorld,
    loaded_taxii,
    taxii_broker,
    taxii_port,
)

pytestmark = needs_sandbox

SOURCE: Final = "taxii-cti"
OVERLAP: Final = timedelta(seconds=300)
LOOKBACK: Final = timedelta(days=30)
SCHEDULE: Final = SilverSchedule(
    notebook_id="detection/silver-taxii-cti", version=1, source=SOURCE, every_seconds=5
)
DETECTION: Final = GoldNotebook.load(
    "detection/gold",
    1,
    notebook_bytes(
        {
            "kind": "gold",
            "capability": "detection",
            "inputs": [{"dataset": "silver.cti_indicators", "source": SOURCE, "read": "changes"}],
            "outputs": ["gold.detection.alerts"],
        },
        "import knots\n",
    ),
)
"""Detection's Gold on the CTI rows: the consumer that opens the schedule's read."""


class ConsumersGate:
    """Open for a read with consumers (the events tick), closed for none (no inventory
    tick: a TAXII collection has none)."""

    async def open(self, consumers: frozenset[object]) -> bool:
        return bool(consumers)


def reads() -> float:
    total = 0.0
    for outcome in ("succeeded", "failed"):
        found = REGISTRY.get_sample_value(
            "knots_scheduled_reads_total", {"source": SOURCE, "outcome": outcome}
        )
        total += found or 0.0
    return total


def at(raw: str | None) -> datetime:
    assert raw is not None
    return datetime.fromisoformat(raw.replace("Z", "+00:00"))


@dataclass
class Rig:
    world: World
    taxii: TaxiiWorld
    sink: MemorySink
    sessions: Sessions
    outcomes: list[TickOutcome]

    async def read(self) -> tuple[db.ScheduledRead, list[str], datetime]:
        """One scheduled read: its row, the STIX ids it sealed and its first
        ``added_after``. Both clocks move on."""
        sealed, sent = len(self.sink.sealed), len(self.taxii.added_after)
        before = reads()
        self.taxii.now += timedelta(seconds=1)
        self.world.clock.offset += 5.5
        await until(lambda: reads() > before, seconds=30)
        found = await last_read(self.sessions, SOURCE)
        assert found is not None
        assert len(self.taxii.added_after) > sent
        return found, self.sink.sealed[sealed:], at(self.taxii.added_after[sent])


@pytest.fixture
async def rig(worlds: Worlds, owner: Sessions, tmp_path: Path) -> Rig:
    async with owner() as session, session.begin():
        await session.execute(delete(db.ScheduledRead).where(db.ScheduledRead.source_id == SOURCE))
    taxii = TaxiiWorld()
    loaded = loaded_taxii(tmp_path)
    broker = taxii_broker(taxii, loaded, tmp_path)
    sink = MemorySink()
    outcomes: list[TickOutcome] = []

    async def events(_schedule: SilverSchedule, _observed: datetime, outcome: TickOutcome) -> None:
        outcomes.append(outcome)

    world = await worlds.start(
        StaticNotebooks(gold=[DETECTION], silver=[SCHEDULE]),
        now=lambda: taxii.now + AHEAD,
        inner=lambda _spec, request: taxii_port(loaded, broker, request, sink),
        extra=[loaded.spec()],
        read_gate=ConsumersGate(),
        reads=ScheduledReadSettings(lookback_days=30, overlap_seconds=300),
        events_sink=events,
    )
    await until(lambda: f"intake:{SOURCE}" in world.host.held())
    return Rig(world, taxii, sink, worlds.sessions, outcomes)


async def test_the_read_resumes_from_the_server_s_cursor_and_reads_the_old_gap(rig: Rig) -> None:
    """The first read goes 30 days back on the worker's clock, less the overlap. The cursor
    is the server's time of adding, not the worker's start. An indicator added a minute
    after the read on the server's clock lies inside the old gap, which the rule before
    AN-062 never read. Read again, the overlap reads it once more (Silver keeps a version
    once), and the cursor stays."""
    first, sealed, since = await rig.read()
    assert first.status == "succeeded"
    assert abs(since - (first.started_at - LOOKBACK - OVERLAP)) < timedelta(seconds=1)
    assert sealed
    assert first.cursor_at == rig.taxii.last_added()
    assert first.cursor_at is not None
    assert first.cursor_at < first.started_at - OVERLAP
    late, added = rig.taxii.add_indicator(rig.taxii.now + timedelta(minutes=1), "198.51.100.23")
    assert added < first.started_at - OVERLAP
    rig.taxii.now += timedelta(minutes=2)
    second, sealed, since = await rig.read()
    assert since == first.cursor_at - OVERLAP
    assert late in sealed
    assert second.cursor_at == added
    third, sealed, since = await rig.read()
    assert since == added - OVERLAP
    assert late in sealed
    assert third.cursor_at == added
    assert third.succeeded_at is not None
    assert third.succeeded_at > second.started_at


async def test_a_server_clock_that_steps_back_never_moves_the_cursor_back(rig: Rig) -> None:
    """What it adds lies inside the overlap: nothing is skipped."""
    first, _, _ = await rig.read()
    cursor = first.cursor_at
    assert cursor is not None
    stepped, added = rig.taxii.add_late(cursor - timedelta(minutes=2), "198.51.100.24")
    assert added < cursor
    second, sealed, since = await rig.read()
    assert since == cursor - OVERLAP
    assert stepped in sealed
    assert second.cursor_at == cursor
    third, _, since = await rig.read()
    assert (since, third.cursor_at) == (cursor - OVERLAP, cursor)


async def test_without_the_header_the_cursor_stays_and_nothing_is_skipped(rig: Rig) -> None:
    """The source is read again from the same place until a header moves the cursor."""
    first, _, _ = await rig.read()
    cursor = first.cursor_at
    assert cursor is not None
    rig.taxii.header = "missing"
    late, _ = rig.taxii.add_indicator(rig.taxii.now + timedelta(minutes=1), "198.51.100.25")
    second, sealed, since = await rig.read()
    assert second.status == "succeeded"
    assert since == cursor - OVERLAP
    assert late in sealed
    assert second.cursor_at == cursor
    third, sealed, since = await rig.read()
    assert (since, third.cursor_at) == (cursor - OVERLAP, cursor)
    assert late in sealed


async def test_an_unparsable_header_fails_the_read_and_keeps_the_cursor(rig: Rig) -> None:
    first, _, _ = await rig.read()
    cursor = first.cursor_at
    assert cursor is not None
    rig.taxii.header = "garbled"
    late, added = rig.taxii.add_indicator(rig.taxii.now + timedelta(minutes=1), "198.51.100.26")
    second, sealed, since = await rig.read()
    assert (second.status, second.code) == ("failed", "envelope_invalid")
    assert sealed == []
    assert (second.cursor_at, second.succeeded_at) == (cursor, first.succeeded_at)
    rig.taxii.header = "kept"
    third, sealed, since = await rig.read()
    assert since == cursor - OVERLAP
    assert late in sealed
    assert third.cursor_at == added


def demo_v2() -> CompiledConnectors:
    found = {
        path.stem: path.read_bytes()
        for path in sorted((ROOT / "config" / "connectors" / "demo-v2").glob("*.yaml"))
    }
    return compile_connectors(found)


async def test_too_many_pages_fails_every_run_visibly(
    rig: Rig, owner: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Out of AN-062's scope (a partial read needs the broker to keep the pages it read):
    a backlog of more than ``maxPages`` pages since the cursor is a failure on every run,
    never a silent stall. Each run's scheduled read is ``failed`` with the code, the
    source is degraded for its consumers, and the CTI read's record (``cti_reads``,
    ``lastRun`` of the CTI sources page) and its ``cti.ingested`` audit record carry it:
    one audit record per failed run."""
    compiled = demo_v2()
    monkeypatch.setattr(silver_parameters, "in_force", lambda: compiled)
    async with owner() as session, session.begin():
        await session.execute(delete(db.CtiRead))
        await session.execute(
            delete(db.OutboxEvent).where(db.OutboxEvent.event_type == "cti.ingested")
        )
    first, _, _ = await rig.read()
    cursor = first.cursor_at
    assert cursor is not None
    rig.taxii.endless = True
    for _ in range(2):
        found, sealed, since = await rig.read()
        assert (found.status, found.code) == ("failed", "too_many_pages")
        assert sealed == []
        assert since == cursor - OVERLAP
        assert (found.cursor_at, found.succeeded_at) == (cursor, first.succeeded_at)
        assert await source_degraded(rig.sessions, SOURCE, found.started_at)
        async with owner() as session, session.begin():
            row = (await session.execute(select(db.CtiRead))).scalar_one()
        assert (row.instance_id, row.read, row.failed) == ("cti-mock", 0, "too_many_pages")
    async with owner() as session, session.begin():
        records = (
            await session.execute(
                select(db.OutboxEvent).where(db.OutboxEvent.event_type == "cti.ingested")
            )
        ).scalars()
        failed = [r for r in records if "too_many_pages" in str(r.payload)]
    assert len(failed) == 2


async def test_a_cursor_of_the_worker_s_clock_is_read_again_from_30_days_back_once(
    rig: Rig, owner: Sessions
) -> None:
    """The upgrade: before AN-062 the cursor was the worker's start. A server whose clock
    runs behind added objects that that cursor's window never reaches; the first read after
    the upgrade sets the cursor back to a first read, once, so they are read."""
    del owner
    worker = rig.taxii.now + AHEAD - timedelta(minutes=1)
    cursor_by_the_rule_before = worker
    await record_read(rig.sessions, SCHEDULE, worker, None, cursor_by_the_rule_before)
    gap, added = rig.taxii.add_indicator(rig.taxii.now, "198.51.100.27")
    assert added < worker - OVERLAP
    first, sealed, since = await rig.read()
    assert since == worker - OVERLAP
    assert gap not in sealed
    assert first.cursor_at is not None
    assert abs(first.cursor_at - (first.started_at - LOOKBACK)) < timedelta(seconds=1)
    second, sealed, since = await rig.read()
    assert since == first.cursor_at - OVERLAP
    assert gap in sealed
    assert second.cursor_at == rig.taxii.last_added()
    third, _, since = await rig.read()
    assert (since, third.cursor_at) == (rig.taxii.last_added() - OVERLAP, rig.taxii.last_added())
