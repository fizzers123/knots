"""AN-094: a connector scenario reads the fixture world at the world's own time. Its
``fetch: events`` without ``since`` looks back from ``FIXTURE_WORLD_AT``, so the seeded
alerts of 2026-10-27 are read whatever the wall clock says, and an event the mock writes at
its wall-clock time (after an action) is inside the window too."""

from datetime import UTC, datetime
from typing import Final

import pytest

from vibesoar_connectors_mock.remote.wire import Baseline, Signals
from vibesoar_connectors_mock.scenario import build_demo_suite
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_connectors_mock.suite import build_suite
from vibesoar_contracts.connector_content import ConnectorRunStatus, ConnectorScenarioCheck
from vibesoar_mockworld.world import Builder as WorldBuilder
from vibesoar_mockworld.world import World
from vibesoar_worker.connectors.scenarios import (
    FIXTURE_LOOKBACK,
    FIXTURE_WORLD_AT,
    Clock,
    ScenarioResult,
    fixture_since,
    in_process_world,
    run_check,
    wall_clock,
)

from .conftest import FAST, baseline_files, compile_files, job

ENDPOINT: Final = "defender-endpoint"
IN_2030: Final = datetime(2030, 6, 3, 8, 0, tzinfo=UTC)
SCENARIO: Final = b"""name: The seeded alert at any date
steps:
  - id: seeded-alerts
    fetch: events
    expect:
      count: 6
      ids: [da638662145103912345_1827364591, mde-ma-auto-isolate]
      kinds: [alert]
      worldChanged: false
  - id: isolate
    action: endpoint.isolate
    params: {deviceIds: [device:laptop-zh-0388], isolationType: Full, comment: Scenario}
    idempotencyKey: scn-fixture-clock-isolate
    expect: {status: ok, changed: [device:laptop-zh-0388]}
  - id: after-the-action
    fetch: events
    expect: {count: 7, ids: [mde-ma-auto-isolate], worldChanged: false}
"""


def at_2030() -> datetime:
    return IN_2030


CLOCKS: Final = pytest.mark.parametrize("clock", [wall_clock, at_2030], ids=["today", "in-2030"])


def clocked(clock: Clock) -> WorldBuilder:
    """Tenants whose mocks write at ``clock`` (the demo state kept at its seeded time)."""

    def build(tenant_id: str, baseline: Baseline, signals: Signals, label: str | None) -> World:
        suite = build_demo_suite(now=clock) if baseline == "demo" else build_suite(now=clock)
        live = signals == "live"
        sources = build_sources(now=clock, generate=live, scheduled_outages=live)
        return World(tenant_id, suite, sources, baseline, signals, label=label)

    return build


async def _scenario(clock: Clock) -> ScenarioResult:
    compilation = compile_files(ENDPOINT, baseline_files(ENDPOINT))
    world = in_process_world(clocked(clock), clock=clock)
    try:
        return await run_check(
            job(
                compilation,
                ConnectorScenarioCheck.AUTHOR_SCENARIO,
                scenario_id="fixture-clock",
                scenario=SCENARIO,
            ),
            world,
            FAST,
        )
    finally:
        await world.aclose()


@CLOCKS
async def test_a_scenario_reads_the_seeded_alerts_and_the_action_s_event(clock: Clock) -> None:
    result = await _scenario(clock)
    assert result.status is ConnectorRunStatus.PASSED, result


@CLOCKS
def test_the_window_starts_before_the_fixture_world_whatever_the_date(clock: Clock) -> None:
    assert fixture_since(clock) == FIXTURE_WORLD_AT - FIXTURE_LOOKBACK


def test_a_wall_clock_before_the_fixture_world_still_holds_its_last_days() -> None:
    def before() -> datetime:
        return FIXTURE_WORLD_AT - FIXTURE_LOOKBACK

    assert fixture_since(before) == FIXTURE_WORLD_AT - 2 * FIXTURE_LOOKBACK
