"""NB-042: the scheduled read of ``fortigate`` (the shipped ``silver-fortigate.ipynb``,
every 900 s) sends nothing while ``firewall_policy`` is ``legacy`` (the user's decision for
NB-041: Silver producers get scheduled reads, sending nothing while every consumer is
``legacy``), and the golden wire log stays byte for byte. The gate is NB-041's
(``capability_data.runtime``). Synthetic data only."""

import asyncio
import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import CapabilitySwitchMode, EquivalenceRunStatus
from vibesoar_db import capability_switches as switches
from vibesoar_db import models as db
from vibesoar_worker.capability_data.catalog import BaselineNotebooks, StaticNotebooks
from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.kernels.tick import Fetched, JsonObject, TickOutcome, TickPort, TickRequest

from .conftest import Sessions, needs_sandbox
from .support import World, Worlds, until

ROOT: Final = Path(__file__).resolve().parents[4]
CAPABILITIES: Final = ROOT / "capabilities"
GOLDEN: Final = ROOT / "packages/connectors-mock/tests/remote/golden/wire-2026-11.jsonl"
GOLDEN_SHA256: Final = "4a5d22fc057d0ee9d6958c0faf2c6b217aab5a414b1cf29106df92a5c0037b54"
"""The frozen golden wire log of the run (``docs/history/notebooks/NOTEBOOKS_BACKLOG.md``
section 0)."""


class CountingPort(TickPort):
    """A broker stand-in: counts what the intake would send, answers an empty page."""

    fetches = 0

    async def fetch(self, name: str, params: JsonObject) -> Fetched:
        del name, params
        CountingPort.fetches += 1
        return Fetched([])


def _port(_spec: KernelSpec, _request: TickRequest) -> TickPort:
    return CountingPort()


async def test_the_shipped_silver_fortigate_names_its_schedule() -> None:
    loaded = await BaselineNotebooks(CAPABILITIES).load()
    [fortigate] = [s for s in loaded.silver if s.source == "fortigate"]
    assert (fortigate.notebook_id, fortigate.every_seconds) == (
        "firewall_policy/silver-fortigate",
        900,
    )
    assert fortigate.intake_kernel == "intake:fortigate"


def test_the_golden_wire_log_is_byte_identical() -> None:
    assert hashlib.sha256(GOLDEN.read_bytes()).hexdigest() == GOLDEN_SHA256


async def _world(worlds: Worlds) -> tuple[World, list[TickOutcome], int]:
    """The shipped silver-fortigate's schedule and firewall_policy's shipped Gold notebook
    (the consumer that makes the read wanted) on a kernel host with the runtime's own gate."""
    loaded = await BaselineNotebooks(CAPABILITIES).load()
    [fortigate] = [s for s in loaded.silver if s.source == "fortigate"]
    gold = [g for g in loaded.gold if g.capability is Capability.FIREWALL_POLICY]
    assert len(gold) == 1
    intake = KernelSpec(
        notebook_id="firewall_policy/bronze-fortigate",
        version=1,
        notebook=(CAPABILITIES / "firewall_policy" / "bronze/bronze-fortigate.ipynb").read_bytes(),
    )
    outcomes: list[TickOutcome] = []

    async def sink(_schedule: object, outcome: TickOutcome) -> None:
        outcomes.append(outcome)

    CountingPort.fetches = 0
    world = await worlds.start(
        StaticNotebooks(gold=gold, silver=[fortigate]), inner=_port, extra=[intake], sinks=[sink]
    )
    await until(lambda: "intake:fortigate" in world.host.held())
    return world, outcomes, fortigate.every_seconds


LONG_ENOUGH_FOR_A_SCHEDULED_TICK_SECONDS: Final = 3


@needs_sandbox
async def test_with_firewall_policy_on_legacy_the_schedule_sends_nothing(worlds: Worlds) -> None:
    world, outcomes, every = await _world(worlds)
    two_intervals_past_any_phase = 2 * every + 1
    world.clock.offset += two_intervals_past_any_phase
    await asyncio.sleep(LONG_ENOUGH_FOR_A_SCHEDULED_TICK_SECONDS)
    assert (CountingPort.fetches, outcomes) == (0, [])
    assert hashlib.sha256(GOLDEN.read_bytes()).hexdigest() == GOLDEN_SHA256


@needs_sandbox
async def test_with_firewall_policy_on_gold_the_schedule_reads(
    worlds: Worlds, owner: Sessions
) -> None:
    """The control: the same world reads once ``firewall_policy`` is switched to ``gold``."""
    await switch_to_gold(owner)
    try:
        world, outcomes, every = await _world(worlds)
        world.clock.offset += 2 * every + 1
        await until(lambda: bool(outcomes))
        assert CountingPort.fetches >= 1
    finally:
        await back_to_legacy(owner)


JUSTIFICATION: Final = "NB-042 control: the scheduled read of FortiGate opens on gold"


async def switch_to_gold(owner: Sessions) -> None:
    now = datetime.now(UTC)
    run_id = uuid.uuid4()
    async with owner() as session, session.begin():
        session.add(
            db.GoldEquivalenceRunRow(
                id=run_id,
                capability=Capability.FIREWALL_POLICY,
                gold_version=1,
                requested_by="admin1",
                justification=JUSTIFICATION,
                started_at=now - timedelta(minutes=2),
                ended_at=now - timedelta(minutes=1),
                status=EquivalenceRunStatus.PASSED,
                consumers=["firewall-inventory"],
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
                capability=Capability.FIREWALL_POLICY,
                mode=CapabilitySwitchMode.GOLD,
                gold_version=1,
                equivalence_run_id=run_id,
                justification=JUSTIFICATION,
                switched_by="admin2",
                switched_at=now - timedelta(seconds=30),
            ),
        )


async def back_to_legacy(owner: Sessions) -> None:
    """The rollback (append-only: a newer row), so later tests see ``legacy``."""
    async with owner() as session, session.begin():
        await switches.add_recorded(
            session,
            db.CapabilitySwitchRow(
                id=uuid.uuid4(),
                capability=Capability.FIREWALL_POLICY,
                mode=CapabilitySwitchMode.LEGACY,
                justification=JUSTIFICATION,
                switched_by="admin2",
                switched_at=datetime.now(UTC),
            ),
        )
