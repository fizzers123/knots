"""VIBESOAR_DEMO_CONNECTORS=http: the worker reaches the mock world over HTTP (LV-010).

Since the cut-over (CN-021) the content products are reached through their definitions;
these tests take the shipped baseline (``content-baseline``), which needs no database, and
``tests/connectors`` covers the active versions of ``content``."""

import time
from pathlib import Path
from uuid import UUID

import pytest
from pydantic import SecretStr

from vibesoar_connectors_mock import MOCK_CLASSES, SEEDED_ALERTS
from vibesoar_connectors_mock.remote import RemoteConnector
from vibesoar_connectors_mock.sources import SOURCE_IDS
from vibesoar_contracts.enums import ConnectorState
from vibesoar_worker import connectors, demo
from vibesoar_worker.actions import runtime as actions_runtime
from vibesoar_worker.detection import runtime as detection_runtime
from vibesoar_worker.signals import runtime as signals_runtime
from vibesoar_worker.ueba import runtime as ueba_runtime

DEAD_WORLD = "http://127.0.0.1:1"
"""Nothing listens on port 1: the mock world is down."""
BASELINE = connectors.ConnectorSource.CONTENT_BASELINE
CODE_IDS = {"cyberark", "entra-pim", "portal"}


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    """``local`` selects the demo egress allowlist."""
    monkeypatch.setattr(demo, "_suite", None)
    monkeypatch.setattr(demo, "_content", None)
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "local")
    monkeypatch.delenv("VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST", raising=False)
    monkeypatch.setattr(demo, "_installed", False)
    monkeypatch.setattr(actions_runtime, "_factories", [])
    monkeypatch.setattr(ueba_runtime, "_factories", [])
    monkeypatch.setattr(detection_runtime, "_factories", [])
    monkeypatch.setattr(detection_runtime, "_known_alerts", {})


async def _defer(_run_id: UUID) -> None:
    return None


async def test_http_mode_registers_remote_products_with_every_runtime() -> None:
    """The world holds the seeded scenario already: detection reads it, no simulator."""
    settings = demo.DemoSettings(
        demo_connectors="http",
        mock_world_url=DEAD_WORLD,
        detection_simulator="sec-inc-48213",
        connector_source=BASELINE,
    )
    assert demo.install(settings)

    assert len(actions_runtime._factories) == len(MOCK_CLASSES)
    assert len(ueba_runtime._factories) == len(MOCK_CLASSES)
    assert len(detection_runtime._factories) == len(MOCK_CLASSES)
    assert detection_runtime._known_alerts == SEEDED_ALERTS
    service = await actions_runtime.build_default_service(_defer)
    runners = service.registry.runners()
    assert len(runners) == len(MOCK_CLASSES)
    assert {"endpoint.isolate", "firewall.update_policy"} <= {
        spec.id for spec in service.registry.catalog.specs()
    }
    assert demo._content is not None
    for connector in demo._content:
        code = getattr(connector, "connector_id", "") in CODE_IDS
        assert isinstance(connector, RemoteConnector if code else connectors.VersionedConnector)


async def test_a_dead_world_degrades_health_quickly_and_registration_still_works(
    tmp_path: Path,
) -> None:
    """NFR-12: the worker starts and registers while the world is down; calls fail fast."""
    assert demo.install(
        demo.DemoSettings(
            demo_connectors="http", mock_world_url=DEAD_WORLD, connector_source=BASELINE
        )
    )
    settings = actions_runtime.ActionsSettings(dev_secrets_file=tmp_path / "secrets.json")
    from vibesoar_connectors_mock import ensure_dev_secrets

    ensure_dev_secrets(settings.dev_secrets_file)
    service = await actions_runtime.build_default_service(_defer, settings)
    started = time.monotonic()
    for runner in service.registry.runners():
        report = await runner.health()
        assert report.state is ConnectorState.DOWN, runner.connector_id
        assert "mock-world" in (report.message or "")
    assert time.monotonic() - started < 10


def test_the_detection_simulator_is_off_against_the_world() -> None:
    simulated = detection_runtime.RuntimeSettings(detection_simulator="sec-inc-48213")
    assert simulated.simulates
    over_http = detection_runtime.RuntimeSettings(
        detection_simulator="sec-inc-48213", demo_connectors="http"
    )
    assert not over_http.simulates


async def test_the_intake_reads_the_sources_from_the_world() -> None:
    settings = signals_runtime.RuntimeSettings(
        database_url=SecretStr("postgresql://nobody@127.0.0.1:1/none"),
        signals_simulator="live",
        demo_connectors="http",
        mock_world_url=DEAD_WORLD,
        connector_source=BASELINE,
    )
    intake = await signals_runtime.build_default_intake(settings)
    assert sorted(intake.connectors) == sorted(SOURCE_IDS)
    for source_id, connector in intake.connectors.items():
        code = source_id in CODE_IDS
        assert isinstance(connector, RemoteConnector if code else connectors.VersionedConnector)


async def test_mock_mode_keeps_the_in_process_sources() -> None:
    settings = signals_runtime.RuntimeSettings(
        database_url=SecretStr("postgresql://nobody@127.0.0.1:1/none"),
        signals_simulator="live",
        demo_connectors="mock",
    )
    intake = await signals_runtime.build_default_intake(settings)
    assert not any(isinstance(c, RemoteConnector) for c in intake.connectors.values())
    assert not any(isinstance(c, connectors.VersionedConnector) for c in intake.connectors.values())
