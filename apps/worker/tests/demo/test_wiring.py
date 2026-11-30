"""VIBESOAR_DEMO_CONNECTORS=mock registers the mock suite with the worker runtimes."""

from pathlib import Path
from uuid import UUID

import pytest

from vibesoar_connectors_mock import MOCK_CLASSES, SEEDED_ALERTS, ensure_dev_secrets
from vibesoar_connectors_mock import demo as world
from vibesoar_contracts.enums import ConnectorState
from vibesoar_worker import demo
from vibesoar_worker.actions import runtime as actions_runtime
from vibesoar_worker.detection import runtime as detection_runtime
from vibesoar_worker.ueba import runtime as ueba_runtime


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(demo, "_suite", None)
    monkeypatch.setattr(demo, "_installed", False)
    monkeypatch.setattr(actions_runtime, "_factories", [])
    monkeypatch.setattr(ueba_runtime, "_factories", [])
    monkeypatch.setattr(detection_runtime, "_factories", [])
    monkeypatch.setattr(detection_runtime, "_known_alerts", {})


async def _defer(_run_id: UUID) -> None:
    return None


async def test_mock_mode_registers_one_suite_with_every_runtime() -> None:
    assert demo.install(demo.DemoSettings(demo_connectors="mock"))
    installed_again = demo.install(demo.DemoSettings(demo_connectors="mock"))
    assert installed_again

    assert len(actions_runtime._factories) == len(MOCK_CLASSES)
    assert len(ueba_runtime._factories) == len(MOCK_CLASSES)
    assert len(detection_runtime._factories) == len(MOCK_CLASSES)
    service = await actions_runtime.build_default_service(_defer)
    actions = {spec.id for spec in service.registry.catalog.specs()}
    assert {"endpoint.isolate", "firewall.update_policy", "entra.require_mfa_reregistration"} <= (
        actions
    )
    assert len(service.registry.runners()) == len(MOCK_CLASSES)


async def test_the_detection_simulator_keeps_its_own_suite() -> None:
    settings = demo.DemoSettings(demo_connectors="mock", detection_simulator="sec-inc-48213")
    assert demo.install(settings)
    assert detection_runtime._factories == []
    assert len(actions_runtime._factories) == len(MOCK_CLASSES)


def test_off_by_default() -> None:
    assert not demo.install(demo.DemoSettings(demo_connectors="none"))
    assert actions_runtime._factories == []


async def test_mock_suite_authenticates_with_the_dev_file_and_holds_the_seeded_world(
    tmp_path: Path,
) -> None:
    """Bugs 1 and 2: before, every mock call failed with SecretNotFoundError (no
    ``<id>/api-token``) and the suite held only the baseline, without the incident."""
    secrets_file = tmp_path / "dev-secrets.json"
    assert demo.install(demo.DemoSettings(demo_connectors="mock"))
    settings = actions_runtime.ActionsSettings(dev_secrets_file=secrets_file)

    ensure_dev_secrets(secrets_file)
    service = await actions_runtime.build_default_service(_defer, settings)
    for runner in service.registry.runners():
        report = await runner.health()
        assert report.state is ConnectorState.OK, runner.connector_id
    mocks = demo._suite
    assert mocks is not None
    assert world.LAPTOP in mocks.defender_endpoint.isolated
    assert len(mocks.defender_office.messages) == 2
    assert detection_runtime._known_alerts == SEEDED_ALERTS


async def test_without_tokens_the_mocks_refuse_like_the_e2e_run(tmp_path: Path) -> None:
    assert demo.install(demo.DemoSettings(demo_connectors="mock"))
    settings = actions_runtime.ActionsSettings(dev_secrets_file=tmp_path / "missing.json")
    service = await actions_runtime.build_default_service(_defer, settings)
    report = await service.registry.runner("defender-endpoint").health()
    assert report.state is not ConnectorState.OK
