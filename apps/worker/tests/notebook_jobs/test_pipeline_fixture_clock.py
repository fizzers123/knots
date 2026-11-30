"""AN-094: the Silver and Gold TEST pipelines read the fixture world at its own time. An
intake tick looks back from ``FIXTURE_WORLD_AT``, not from the wall clock, so the seeded
Defender alerts of 2026-10-27 reach Silver and Gold whatever the date: with the clock of
the world and its readers at today and in 2030, the pipelines read the same records."""

import json
import platform
import shutil
import sys
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

import pytest
from knots.sandbox import landlock_abi

from vibesoar_connector_sdk.content.capability import CapabilityFolder
from vibesoar_connectors_mock.remote.wire import Baseline, Signals
from vibesoar_connectors_mock.scenario import build_demo_suite
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_connectors_mock.suite import build_suite
from vibesoar_contracts.enums import Capability
from vibesoar_mockworld.world import Builder as WorldBuilder
from vibesoar_mockworld.world import World
from vibesoar_worker.connectors.scenarios import (
    FIXTURE_WORLD_AT,
    Clock,
    ScenarioWorld,
    in_process_world,
    wall_clock,
)
from vibesoar_worker.notebooks.folder import NotebookUnderTest, notebook_of, read_directory
from vibesoar_worker.notebooks.gold_pipeline import GoldPipelineResult, run_gold_pipeline
from vibesoar_worker.silver_records.pipeline import run_pipeline

ROOT: Final = Path(__file__).resolve().parents[4]
SHIPPED: Final = ROOT / "capabilities"
DETECTION: Final = SHIPPED / "detection"
IN_2030: Final = datetime(2030, 6, 3, 8, 0, tzinfo=UTC)
SEALED_AT: Final = datetime(2026, 11, 26, 9, 0, tzinfo=UTC)
SEEDED_EVENTS: Final = frozenset(
    {
        "da638662145103912345_1827364591",
        "mde-evt-00001",
        "mde-evt-00002",
        "mde-evt-00003",
        "mde-evt-00004",
        "mde-ma-auto-isolate",
    }
)
SEEDED_ALERT: Final = "da638662145103912345_1827364591"
REFUSED_GOLD: Final = """import knots

for record in knots.read("silver.endpoint_alerts", source="defender-endpoint"):
    knots.emit("gold.detection.alerts", {"provider": "defender-endpoint"})
"""


def _sandbox() -> bool:
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _sandbox(), reason="Gold and Silver notebooks run sandboxed: Linux x86-64, Landlock ABI 6"
)


def capabilities(tmp_path: Path, gold_code: str | None = None) -> Path:
    """The shipped Detection and Identity folders; ``gold_code`` as Detection's only Gold
    code cell."""
    root = tmp_path / "capabilities"
    ignore = shutil.ignore_patterns("__pycache__", ".pytest_cache")
    for name in ("detection", "identity"):
        shutil.copytree(SHIPPED / name, root / name, ignore=ignore)
    if gold_code is not None:
        path = root / "detection" / "gold" / "gold.ipynb"
        document = json.loads(path.read_bytes())
        document["cells"] = [
            {
                "cell_type": "code",
                "metadata": {},
                "source": gold_code,
                "outputs": [],
                "execution_count": None,
            }
        ]
        path.write_text(json.dumps(document, indent=1))
    return root


def folders_of(root: Path) -> Callable[[Capability], Awaitable[CapabilityFolder]]:
    async def folders(capability: Capability) -> CapabilityFolder:
        return read_directory(root / capability.value)

    return folders


def gold_of(root: Path) -> NotebookUnderTest:
    return notebook_of(read_directory(root / "detection"), "gold")


def at_2030() -> datetime:
    return IN_2030


def at_the_fixture_world() -> datetime:
    return FIXTURE_WORLD_AT


CLOCKS: Final = pytest.mark.parametrize("clock", [wall_clock, at_2030], ids=["today", "in-2030"])


def clocked(clock: Clock) -> WorldBuilder:
    """Tenants whose mocks write at ``clock`` (the demo state kept at its seeded time)."""

    def build(tenant_id: str, baseline: Baseline, signals: Signals, label: str | None) -> World:
        suite = build_demo_suite(now=clock) if baseline == "demo" else build_suite(now=clock)
        live = signals == "live"
        sources = build_sources(now=clock, generate=live, scheduled_outages=live)
        return World(tenant_id, suite, sources, baseline, signals, label=label)

    return build


def world_at(clock: Clock) -> Callable[[], ScenarioWorld]:
    return lambda: in_process_world(clocked(clock), clock=clock)


def _ids(keys: set[tuple[str, str]], dataset: str) -> set[str]:
    return {key.split('","')[1].rstrip('"]') for ref, key in keys if ref == dataset}


@CLOCKS
async def test_the_silver_pipeline_reads_the_seeded_alerts_whatever_the_date(
    clock: Clock,
) -> None:
    silver = notebook_of(read_directory(DETECTION), "silver-defender-endpoint")
    world = world_at(clock)()
    try:
        result = await run_pipeline(
            silver, world, flow_id="detection-silver-defender-endpoint", version=1, now=SEALED_AT
        )
    finally:
        await world.aclose()
    assert result.passed, result.summary
    keys = {(r.target.ref, r.key) for r in result.prepared}
    assert _ids(keys, "silver.events") == SEEDED_EVENTS
    assert _ids(keys, "silver.endpoint_alerts") == {SEEDED_ALERT}


def _read(result: GoldPipelineResult) -> tuple[int, int, tuple[str, ...]]:
    return result.inputs, result.records, result.sources


@CLOCKS
async def test_the_gold_pipeline_reads_what_it_reads_at_the_fixture_world_s_time(
    tmp_path: Path, clock: Clock
) -> None:
    root = capabilities(tmp_path)
    at_the_world = await run_gold_pipeline(
        gold_of(root), folders_of(root), world_at(at_the_fixture_world)
    )
    result = await run_gold_pipeline(gold_of(root), folders_of(root), world_at(clock))
    assert at_the_world.passed, at_the_world.summary
    assert result.passed, result.summary
    assert result.inputs > 0
    assert _read(result) == _read(at_the_world)


@CLOCKS
async def test_a_refused_gold_record_on_the_seeded_alerts_fails_whatever_the_date(
    tmp_path: Path, clock: Clock
) -> None:
    root = capabilities(tmp_path, REFUSED_GOLD)
    result = await run_gold_pipeline(gold_of(root), folders_of(root), world_at(clock))
    assert not result.passed
    assert set(result.refused) == {"gold.detection.alerts:record_invalid"}
