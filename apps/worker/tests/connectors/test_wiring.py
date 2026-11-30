"""``VIBESOAR_CONNECTOR_SOURCE=content-baseline`` reaches every runtime of the worker:
actions (and so enrichment, playbooks and the inventory sync), UEBA, detection and the
signal intake; ``content`` (the default since the cut-over, CN-021) puts the active
versions' connectors there, with the tier-0 products and the portal as code."""

from pathlib import Path
from uuid import UUID

import pytest
from pydantic import SecretStr

from vibesoar_connector_sdk.broker import DeclarativeConnector
from vibesoar_connectors_mock import MOCK_CLASSES
from vibesoar_connectors_mock.remote import RemoteConnector
from vibesoar_connectors_mock.sources import SOURCE_IDS
from vibesoar_worker import connectors, demo
from vibesoar_worker.actions import runtime as actions_runtime
from vibesoar_worker.detection import runtime as detection_runtime
from vibesoar_worker.signals import runtime as signals_runtime
from vibesoar_worker.ueba import runtime as ueba_runtime

DEAD_WORLD = "http://127.0.0.1:1"
CONTENT = connectors.ConnectorSource.CONTENT_BASELINE


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    """The local environment, for the demo egress allowlist; each test names its source."""
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "local")
    monkeypatch.delenv("VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST", raising=False)
    monkeypatch.delenv("VIBESOAR_CONNECTOR_SOURCE", raising=False)
    monkeypatch.setattr(demo, "_suite", None)
    monkeypatch.setattr(demo, "_content", None)
    monkeypatch.setattr(demo, "_installed", False)
    monkeypatch.setattr(actions_runtime, "_factories", [])
    monkeypatch.setattr(ueba_runtime, "_factories", [])
    monkeypatch.setattr(detection_runtime, "_factories", [])
    monkeypatch.setattr(detection_runtime, "_known_alerts", {})


async def _defer(_run_id: UUID) -> None:
    return None


async def test_content_baseline_registers_with_every_runtime(
    baseline_dir: Path, secrets_file: Path
) -> None:
    """The definitions' actions are offered and tier 0 stays code; a product without a
    definition here is not offered."""
    settings = demo.DemoSettings(
        demo_connectors="http",
        mock_world_url=DEAD_WORLD,
        connector_source=CONTENT,
        connector_baseline_dir=baseline_dir,
    )
    assert demo.install(settings)
    for runtime_factories in (
        actions_runtime._factories,
        ueba_runtime._factories,
        detection_runtime._factories,
    ):
        assert len(runtime_factories) == len(MOCK_CLASSES)

    service = await actions_runtime.build_default_service(
        _defer, actions_runtime.ActionsSettings(dev_secrets_file=secrets_file)
    )
    runners = {r.connector_id: r for r in service.registry.runners()}
    assert sorted(runners) == sorted(c.connector_id for c in MOCK_CLASSES)
    action_ids = {spec.id for spec in service.registry.catalog.specs()}
    assert "endpoint.isolate" in action_ids
    assert "pim.activate_role" in action_ids
    assert "firewall.update_policy" not in action_ids
    assert not hasattr(demo, "_remote"), "no code client for a content product"
    assert demo._content is not None
    assert isinstance(
        next(c for c in demo._content if getattr(c, "connector_id", "") == "defender-endpoint"),
        connectors.VersionedConnector,
    )
    version = connectors.active_version("defender-endpoint")
    assert version is not None
    assert version.version == 1
    assert connectors.active_version("cyberark") is None


async def test_the_intake_reads_the_baseline_sources(
    baseline_dir: Path, secrets_file: Path
) -> None:
    settings = signals_runtime.RuntimeSettings(
        database_url=SecretStr("postgresql://nobody@127.0.0.1:1/none"),
        signals_simulator="live",
        demo_connectors="http",
        mock_world_url=DEAD_WORLD,
        dev_secrets_file=secrets_file,
        connector_source=CONTENT,
        connector_baseline_dir=baseline_dir,
    )
    intake = await signals_runtime.build_default_intake(settings)
    assert sorted(intake.connectors) == sorted(SOURCE_IDS)
    assert isinstance(intake.connectors["defender-xdr"], DeclarativeConnector)
    assert isinstance(intake.connectors["portal"], RemoteConnector)
    assert isinstance(intake.connectors["sentinel"], connectors.UnavailableConnector)


async def test_content_wires_the_active_connectors_and_the_portal_stays_code(
    baseline_dir: Path, secrets_file: Path
) -> None:
    """``content`` is the break-glass rollback since NB-060 (the default is notebooks). The
    process's runtime is installed, one per process."""
    from vibesoar_worker.connectors import activation

    settings = signals_runtime.RuntimeSettings(
        database_url=SecretStr("postgresql://nobody@127.0.0.1:1/none"),
        signals_simulator="live",
        demo_connectors="http",
        mock_world_url=DEAD_WORLD,
        dev_secrets_file=secrets_file,
        connector_baseline_dir=baseline_dir,
        connector_source=connectors.ConnectorSource.CONTENT,
    )
    try:
        intake = await signals_runtime.build_default_intake(settings)
        assert isinstance(intake.connectors["portal"], RemoteConnector)
        for source_id, connector in intake.connectors.items():
            if source_id != "portal":
                assert isinstance(connector, activation.ActiveConnector), source_id
        assert activation.current() is not None
    finally:
        activation.install(None)
