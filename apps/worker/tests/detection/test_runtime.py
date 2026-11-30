import itertools
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

import vibesoar_worker
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import MOCK_CLASSES
from vibesoar_contracts.tickets import SlaTarget
from vibesoar_worker.app import app
from vibesoar_worker.detection import DetectionService, runtime, sla, tasks
from vibesoar_worker.detection.store import code, escape
from vibesoar_worker.discovery import discover_task_modules


@pytest.fixture(autouse=True)
def _reset_runtime() -> Iterator[None]:
    yield
    runtime.configure(None)


def test_poll_task_is_registered_periodic_and_discovered() -> None:
    assert "vibesoar_worker.detection" in discover_task_modules(vibesoar_worker)
    assert app.tasks[tasks.TASK_NAME] is tasks.poll_detection
    assert tasks.poll_detection.queue == "detection"
    assert tasks.poll_detection.lock == tasks.LOCK
    periodic = [
        p for p in app.periodic_registry.periodic_tasks.values() if p.task.name == tasks.TASK_NAME
    ]
    assert len(periodic) == 1
    assert periodic[0].configure_kwargs.get("queueing_lock") == tasks.LOCK


def test_poll_runs_at_least_every_two_seconds() -> None:
    (periodic,) = [
        p for p in app.periodic_registry.periodic_tasks.values() if p.task.name == tasks.TASK_NAME
    ]
    assert periodic.cron == tasks.CRON
    schedule = periodic.croniter
    schedule.set_current(start_time=1_700_000_000)
    ticks: list[float] = [float(schedule.get_next(ret_type=float)) for _ in range(5)]
    gaps = {round(b - a) for a, b in itertools.pairwise(ticks)}
    assert gaps == {2}


async def test_task_uses_the_configured_service(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    service = DetectionService(async_sessionmaker[AsyncSession](), ConnectorRegistry())

    async def fake_poll() -> None:
        calls.append("poll")

    monkeypatch.setattr(service, "poll_once", fake_poll)
    runtime.configure(service)
    assert await runtime.get_service() is service
    await tasks.poll_detection(timestamp=1_700_000_000)
    assert calls == ["poll"]


async def test_simulator_setting_replays_the_scenario_into_the_mocks(tmp_path: Path) -> None:
    settings = runtime.RuntimeSettings(
        detection_simulator="sec-inc-48213", dev_secrets_file=tmp_path / "none.json"
    )
    registry = await runtime.build_registry(settings)
    events = await registry.runner("defender-endpoint").fetch_events(
        datetime(2000, 1, 1, tzinfo=UTC)
    )
    assert [e.kind for e in events].count("alert") == 1
    assert len(registry.runners()) == len(MOCK_CLASSES)


async def test_unknown_simulator_scenario_fails_fast(tmp_path: Path) -> None:
    settings = runtime.RuntimeSettings(
        detection_simulator="nope", dev_secrets_file=tmp_path / "none.json"
    )
    with pytest.raises(ValueError, match="unknown scenario"):
        await runtime.build_registry(settings)


async def test_without_simulator_only_registered_factories_are_used(tmp_path: Path) -> None:
    settings = runtime.RuntimeSettings(dev_secrets_file=tmp_path / "none.json")
    registry = await runtime.build_registry(settings)
    assert registry.runners() == []


def test_markdown_helpers_neutralise_producer_text() -> None:
    assert escape("[click](javascript:x) **b** <img>") == (
        "\\[click\\](javascript:x) \\*\\*b\\*\\* \\<img\\>"
    )
    assert code("device:laptop-zh-0412") == "`device:laptop-zh-0412`"
    assert code("a`b") == "a\\`b"


def test_sla_shapes_match_the_ticketing_core() -> None:
    assert sla.parse_targets({"containment": 60}) == [SlaTarget(name="containment", minutes=60)]
    assert sla.parse_targets(
        {"targets": [{"name": "resolution", "minutes": 4320, "businessHours": True}]}
    ) == [SlaTarget(name="resolution", minutes=4320, business_hours=True)]
    assert sla.parse_targets({"containment": "soon"}) is None
    assert sla.parse_targets({}) is None
    friday_17_00_in_zurich = datetime(2026, 10, 30, 16, 0, tzinfo=UTC)
    due = sla.due_at(
        friday_17_00_in_zurich, SlaTarget(name="resolution", minutes=24 * 60, business_hours=True)
    )
    assert due == datetime(2026, 11, 2, 16, 0, tzinfo=UTC), "the weekend does not count"
