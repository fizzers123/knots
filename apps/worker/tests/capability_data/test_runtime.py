"""The Gold runtime end to end (ND11, NB-034): a Silver commit ticks the capability's Gold
kernel through the host, the tick's records are validated against the contract and
committed in one transaction; a refused record is counted and never stored; a failing or
crashing Gold kernel leaves the capability on its last Gold state (NFR-12) and restarts
under the host's rules; ticks are debounced per capability and scheduled. Real sandboxed
kernels, a scratch database, ``LISTEN knots_silver_changed``."""

import asyncio
from dataclasses import dataclass
from typing import Final

import pytest
from knots.protocol import TickOperation
from prometheus_client import REGISTRY
from sqlalchemy import func, select

from vibesoar_contracts.enums import Capability
from vibesoar_db import models as db
from vibesoar_worker.capability_data.catalog import SilverSchedule, StaticNotebooks
from vibesoar_worker.capability_data.notify import SilverChange
from vibesoar_worker.capability_data.port import GoldPort
from vibesoar_worker.capability_data.runtime import (
    GoldRuntime,
    GoldTickStatus,
)
from vibesoar_worker.kernels.host import default_ports
from vibesoar_worker.kernels.spec import KernelSpec
from vibesoar_worker.kernels.tick import (
    Fetched,
    JsonObject,
    TickOutcome,
    TickPort,
    TickRequest,
    TickStatus,
)

from .conftest import (
    MARKER,
    Sessions,
    gold_notebook,
    gold_records,
    needs_sandbox,
    notebook_bytes,
    signal,
    write_silver,
)
from .support import OpenGate, Worlds, until

pytestmark = needs_sandbox


def refused_count(code: str) -> float:
    found = REGISTRY.get_sample_value(
        "knots_gold_records_refused_total",
        {"capability": "detection", "dataset": "alerts", "code": code},
    )
    return found or 0.0


async def test_a_silver_commit_ticks_gold_and_commits_its_records(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    """What the tick wrote was observed when its newest input was."""
    world = await worlds.gold()
    await write_silver(sessions, [signal(1), signal(2), signal(3, severity="low")])
    await until(world.wrote_records)
    stored = await gold_records(owner)
    assert sorted(stored) == ["sig-1", "sig-2", "sig-3"]
    assert stored["sig-3"]["severity"] == "low"
    assert stored["sig-1"]["provider"] == "sentinel"
    async with owner() as session:
        observed = await session.scalar(select(func.max(db.GoldRecord.observed_at)))
        versions = set(await session.scalars(select(db.GoldRecord.notebook_version)))
    assert versions == {1}
    assert observed is not None
    assert observed.isoformat() == signal(3)["observedAt"]


async def test_a_record_that_fails_its_contract_is_refused_counted_and_never_stored(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    world = await worlds.gold()
    before = refused_count("record_invalid")
    await write_silver(sessions, [signal(1), signal(2, title="BAD"), signal(3)])
    await until(lambda: any(r.refused for r in world.written()))
    result = next(r for r in world.written() if r.refused)
    assert result.refused == 1
    assert result.report is not None
    assert result.report.by_dataset["alerts"][0] == 2
    assert sorted(await gold_records(owner)) == ["sig-1", "sig-3"]
    assert refused_count("record_invalid") == before + 1


async def test_a_failing_gold_notebook_keeps_the_last_gold_state(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    """Nothing of the failed tick is stored and nothing is lost; the tick is tried again
    after a backoff, never in a loop. Once the Silver record is corrected (a newer
    observation), the next tick writes again."""
    world = await worlds.gold()
    await write_silver(sessions, [signal(1), signal(2)])
    await until(world.wrote_records)
    kept = await gold_records(owner)
    state = world.runtime.state(Capability.DETECTION)
    assert state is not None
    succeeded_at = state.last_success_at
    await write_silver(sessions, [signal(3, title="FAIL"), signal(4)])
    failed = await world.next_result()
    assert failed.status is GoldTickStatus.FAILED
    assert failed.code == "notebook_error"
    assert await gold_records(owner) == kept
    assert state.last_success_at == succeeded_at
    assert state.retry_at is not None
    assert world.runtime.readiness_warnings() == ["gold_failing:detection"]
    assert MARKER not in str(failed)
    await write_silver(sessions, [{**signal(3), "observedAt": signal(10)["observedAt"]}])
    await until(lambda: state.last_failure is None)
    assert sorted(await gold_records(owner)) == ["sig-1", "sig-2", "sig-3", "sig-4"]
    assert world.runtime.readiness_warnings() == []


async def test_a_crashing_gold_kernel_restarts_and_the_capability_keeps_its_gold(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    """The host restarts the kernel after its backoff (NB-014's rules, unchanged)."""
    world = await worlds.gold()
    await write_silver(sessions, [signal(1)])
    await until(world.wrote_records)
    pid = world.host.pid("gold:detection")
    assert pid is not None
    kept = await gold_records(owner)
    await write_silver(sessions, [signal(2, title="CRASH")])
    failed = await world.next_result()
    assert failed.status is GoldTickStatus.FAILED
    assert failed.code == "kernel_lost"
    assert await gold_records(owner) == kept
    await until(lambda: world.host.pid("gold:detection") not in (None, pid))
    status = world.host.status("gold:detection")
    assert status is not None
    assert status.last_restart_reason is not None
    assert status.last_restart_reason.value == "crash"
    seen = len(world.results)
    await write_silver(sessions, [{**signal(2), "observedAt": signal(5)["observedAt"]}])
    await until(lambda: world.wrote_records(seen), 15)
    assert sorted(await gold_records(owner)) == ["sig-1", "sig-2"]


PAST_THE_DEBOUNCE_WINDOW_SECONDS: Final = 0.3


async def test_an_unchanged_gold_record_is_not_written_again(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    world = await worlds.gold()
    await write_silver(sessions, [signal(1), signal(2)])
    await until(world.wrote_records)
    await asyncio.sleep(PAST_THE_DEBOUNCE_WINDOW_SECONDS)
    world.runtime.silver_changed(SilverChange("signals", "sentinel"))
    again = await world.next_result()
    assert again.status is GoldTickStatus.WRITTEN
    assert again.report is not None
    assert again.report.by_dataset == {"alerts": (0, 0, 2)}
    assert {r["_version"] for r in (await gold_records(owner)).values()} == {1}


async def test_a_burst_of_silver_commits_is_debounced_per_capability(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    world = await worlds.gold(debounce_ms=300)
    seen = len(world.results)
    for n in range(10):
        await write_silver(sessions, [signal(n)])
    await until(lambda: len(world.results) > seen)
    await asyncio.sleep(1.0)
    ticks = len(world.results) - seen
    assert 1 <= ticks <= 4, ticks
    assert len(await gold_records(owner)) == 10


async def test_a_change_of_a_dataset_it_does_not_read_ticks_nothing(worlds: Worlds) -> None:
    world = await worlds.gold()
    await asyncio.sleep(0.3)
    seen = len(world.results)
    world.runtime.silver_changed(SilverChange("cloud_sign_ins", "entra-id"))
    await asyncio.sleep(0.5)
    assert len(world.results) == seen


async def test_a_listener_reconnect_ticks_every_capability(worlds: Worlds) -> None:
    world = await worlds.gold()
    await asyncio.sleep(0.3)
    seen = len(world.results)
    what_the_listener_says_after_a_reconnect = None
    world.runtime.silver_changed(what_the_listener_says_after_a_reconnect)
    assert (await world.next_result()).status is GoldTickStatus.WRITTEN
    assert len(world.results) == seen + 1


async def test_a_scheduled_gold_tick_runs_without_a_change(worlds: Worlds) -> None:
    world = await worlds.start(StaticNotebooks(gold=[gold_notebook(every=5)]))
    await until(lambda: bool(world.written()))
    seen = len(world.results)
    past_the_first_spread_tick_of_the_5_s_schedule = 5.5
    world.clock.offset += past_the_first_spread_tick_of_the_5_s_schedule
    await until(lambda: len(world.results) > seen)
    assert world.results[seen].status is GoldTickStatus.WRITTEN


async def test_a_new_gold_version_replaces_the_kernel_and_recomputes(
    worlds: Worlds, sessions: Sessions, owner: Sessions
) -> None:
    """The records name the version that made them, also across the replacement."""
    source = StaticNotebooks(gold=[gold_notebook()])
    world = await worlds.start(source)
    await write_silver(sessions, [signal(1)])
    await until(world.wrote_records)
    upper = """import knots

for signal in knots.read("silver.signals"):
    knots.emit(
        "gold.detection.alerts",
        {
            "provider": "sentinel",
            "externalId": signal["externalId"],
            "via": "sentinel",
            "title": signal["title"].upper(),
            "severity": signal["severity"],
            "occurredAt": signal["observedAt"],
        },
    )
"""
    source.gold = [gold_notebook(upper, version=2)]
    await until(
        lambda: any(r.version == 2 and r.status is GoldTickStatus.WRITTEN for r in world.results),
        15,
    )
    stored = await gold_records(owner)
    assert stored["sig-1"]["title"] == "SUSPICIOUS SIGN-IN"
    async with owner() as session:
        assert set(await session.scalars(select(db.GoldRecord.notebook_version))) == {2}
    status = world.host.status("gold:detection")
    assert status is not None
    assert status.version == 2


async def test_a_gold_tick_from_another_process_validates_but_never_stores(
    worlds: Worlds,
) -> None:
    world = await worlds.gold()
    spec = gold_notebook().spec
    ports = world.runtime.ports(default_ports)
    port = ports(spec, TickRequest(TickOperation.SCHEDULE))
    assert isinstance(port, GoldPort)
    assert port.store is False
    other = KernelSpec(
        notebook_id="identity/bronze-entra-id",
        version=1,
        notebook=notebook_bytes(INTAKE_META, INTAKE_CODE),
    )
    assert type(ports(other, INVENTORY)) is TickPort


INTAKE_META: JsonObject = {
    "kind": "bronze_intake",
    "capability": "identity",
    "source": "entra-id",
    "outputs": ["bronze.entra-id"],
    "requests": {"users": {"effect": "read", "method": "GET", "path": "/users"}},
}
INTAKE_CODE = """import knots

if knots.tick().operation == "inventory":
    knots.fetch("users")
"""
INVENTORY = TickRequest(TickOperation.INVENTORY)


class InventoryPort(TickPort):
    """A broker stand-in that seals one item per fetch."""

    fetches = 0

    async def fetch(self, name: str, params: JsonObject) -> Fetched:
        del params
        InventoryPort.fetches += 1
        item: JsonObject = {
            "id": "00000000-0000-4000-8000-000000000001",
            "sha256": "0" * 64,
            "request": name,
            "data": {"displayName": MARKER},
            "record": None,
        }
        return Fetched([item])


async def test_a_scheduled_silver_tick_reads_a_source_without_a_caller(worlds: Worlds) -> None:
    """A scheduled read is gated (NB-041); this test opens the gate."""
    intake = KernelSpec(
        notebook_id="identity/bronze-entra-id",
        version=1,
        notebook=notebook_bytes(INTAKE_META, INTAKE_CODE),
    )
    silver = SilverSchedule(
        notebook_id="identity/silver-entra-id", version=1, source="entra-id", every_seconds=5
    )
    outcomes: list[tuple[SilverSchedule, TickOutcome]] = []

    async def sink(schedule: SilverSchedule, outcome: TickOutcome) -> None:
        outcomes.append((schedule, outcome))

    InventoryPort.fetches = 0
    world = await worlds.start(
        StaticNotebooks(silver=[silver]),
        inner=lambda _spec, _request: InventoryPort(),
        extra=[intake],
        sinks=[sink],
        read_gate=OpenGate(),
    )
    await until(lambda: "intake:entra-id" in world.host.held())
    world.clock.offset += 5.5
    await until(lambda: bool(outcomes))
    schedule, outcome = outcomes[0]
    assert schedule.source == "entra-id"
    assert outcome.status is TickStatus.DONE
    assert outcome.fetched == ("00000000-0000-4000-8000-000000000001",)
    assert InventoryPort.fetches == 1
    assert MARKER not in str(outcome.to_json())


@dataclass
class _Runtime:
    gold: GoldRuntime | None


async def test_a_failing_capability_shows_in_readyz_and_never_makes_it_unready(
    worlds: Worlds, sessions: Sessions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A warning only: the worker stays ready."""
    from vibesoar_worker import health
    from vibesoar_worker.connectors import notebooks

    world = await worlds.gold()
    monkeypatch.setattr(notebooks, "current", lambda: _Runtime(gold=world.runtime))
    assert "gold_failing:detection" not in health.kernel_warnings()
    await write_silver(sessions, [signal(1, title="FAIL")])
    assert (await world.next_result()).status is GoldTickStatus.FAILED
    assert "gold_failing:detection" in health.kernel_warnings()
    state = health.HealthState(ready=True, connectors=None, bronze=None)
    assert "gold_failing:detection" in state.current_warnings()
    assert state.ready
