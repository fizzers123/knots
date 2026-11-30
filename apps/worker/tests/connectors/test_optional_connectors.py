"""AN-034: the worker hands out optional definitions (``OPTIONAL_CONNECTORS``): the content
runtime's active version under ``content`` and ``notebooks`` (never a kernel bridge, never
an Act notebook), the shipped definition under the baselines; nothing else, and nothing
before a loader is activated. An optional definition without a version is never
"unavailable" for ``/readyz``."""

import json
from pathlib import Path

import pytest

from vibesoar_connector_sdk import Connector, DevFileSecretsProvider
from vibesoar_connector_sdk.broker import DeclarativeConnector, EgressPolicy
from vibesoar_contracts.connector_content import OPTIONAL_CONNECTORS, ConnectorRole
from vibesoar_worker import connectors
from vibesoar_worker.connectors.activation import CONTENT_IDS, ActiveConnector, _roles
from vibesoar_worker.connectors.loader import (
    ConnectorLoader,
    ConnectorSource,
    UnavailableConnector,
)
from vibesoar_worker.connectors.notebooks import NotebookConnector


def _loader(tmp_path: Path, source: ConnectorSource) -> ConnectorLoader:
    path = tmp_path / "secrets.json"
    path.write_text(json.dumps({}))
    return ConnectorLoader(
        DevFileSecretsProvider(path),
        source=source,
        base_url="http://mock-world",
        egress=EgressPolicy(["mock-world"]),
    )


def test_the_baselines_hand_out_the_shipped_definition(tmp_path: Path) -> None:
    for source in (ConnectorSource.CONTENT_BASELINE, ConnectorSource.NOTEBOOKS_BASELINE):
        found = _loader(tmp_path, source).optional("taxii-cti-publish")

        assert isinstance(found, DeclarativeConnector)
        assert not isinstance(found, NotebookConnector)
        assert found.connector_id == "taxii-cti-publish"


@pytest.mark.parametrize("source", [ConnectorSource.CONTENT, ConnectorSource.NOTEBOOKS])
def test_content_and_notebooks_hand_out_the_content_runtime_never_a_bridge(
    tmp_path: Path, source: ConnectorSource, monkeypatch: pytest.MonkeyPatch
) -> None:
    loader = _loader(tmp_path, source)
    marker = UnavailableConnector("taxii-cti", "the content runtime's")
    asked: list[tuple[str, ConnectorRole]] = []

    class Runtime:
        def connector(self, connector_id: str, role: ConnectorRole) -> Connector:
            asked.append((connector_id, role))
            return marker

    monkeypatch.setattr(loader, "runtime", Runtime)

    assert loader.optional("taxii-cti") is marker
    assert asked == [("taxii-cti", ConnectorRole.CONNECTOR)]


def test_only_optional_definitions_are_handed_out(tmp_path: Path) -> None:
    with pytest.raises(KeyError):
        _loader(tmp_path, ConnectorSource.CONTENT_BASELINE).optional("defender-endpoint")


def test_the_activated_loader_answers_and_none_before(tmp_path: Path) -> None:
    connectors.activate(None)
    assert connectors.optional_connector("taxii-cti-publish") is None
    loader = _loader(tmp_path, ConnectorSource.CONTENT_BASELINE)
    connectors.activate(loader)
    try:
        found = connectors.optional_connector("taxii-cti-publish")
        assert isinstance(found, DeclarativeConnector)
    finally:
        connectors.activate(None)


def test_the_runtime_holds_every_optional_definition_as_a_connector() -> None:
    assert set(OPTIONAL_CONNECTORS) <= set(CONTENT_IDS)
    for connector_id in OPTIONAL_CONNECTORS:
        assert _roles(connector_id)
        assert ActiveConnector.__name__ in repr(ActiveConnector)
