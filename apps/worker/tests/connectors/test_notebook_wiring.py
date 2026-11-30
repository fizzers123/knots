"""``VIBESOAR_CONNECTOR_SOURCE=notebooks-baseline`` and ``notebooks`` reach the signal
intake and every runtime of the demo wiring (ND17): a product with a Bronze notebook is a
``NotebookConnector`` over its definition, one without stays its definition, the tier-0
products and the portal stay code; nothing starts a kernel before the first read."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from pydantic import SecretStr

from vibesoar_connectors_mock.remote import RemoteConnector
from vibesoar_worker import connectors
from vibesoar_worker.connectors import notebooks
from vibesoar_worker.connectors.notebooks import NotebookConnector
from vibesoar_worker.signals import runtime as signals_runtime

from .notebook_support import CONNECTORS, write_capabilities

DEAD_WORLD = "http://127.0.0.1:1"


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """The local environment, for the demo egress allowlist."""
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "local")
    monkeypatch.delenv("VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST", raising=False)
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", "postgresql://nobody@127.0.0.1:1/none")
    from vibesoar_worker.connectors import activation

    previous = notebooks.install(None)
    content = activation.current()
    yield
    notebooks.install(previous)
    activation.install(content)


def test_the_new_sources_parse(monkeypatch: pytest.MonkeyPatch) -> None:
    """Notebooks is the default since NB-060."""
    monkeypatch.delenv("VIBESOAR_CONNECTOR_SOURCE", raising=False)
    assert connectors.ConnectorSource("notebooks") is connectors.ConnectorSource.NOTEBOOKS
    assert (
        connectors.ConnectorSource("notebooks-baseline")
        is connectors.ConnectorSource.NOTEBOOKS_BASELINE
    )
    assert connectors.LoaderSettings(_env_file=None).connector_source is (
        connectors.ConnectorSource.NOTEBOOKS
    )


async def test_the_intake_reads_notebook_sources(tmp_path: Path, secrets_file: Path) -> None:
    """The notebook connector's base answers health, describe and actions; no kernel
    starts before the first read."""
    root = write_capabilities(tmp_path / "capabilities", ["defender-xdr"])
    settings = signals_runtime.RuntimeSettings(
        database_url=SecretStr("postgresql://nobody@127.0.0.1:1/none"),
        signals_simulator="live",
        demo_connectors="http",
        mock_world_url=DEAD_WORLD,
        dev_secrets_file=secrets_file,
        connector_source=connectors.ConnectorSource.NOTEBOOKS_BASELINE,
        connector_baseline_dir=CONNECTORS,
        notebooks_baseline_dir=root,
    )
    intake = await signals_runtime.build_default_intake(settings)
    xdr = intake.connectors["defender-xdr"]
    assert isinstance(xdr, NotebookConnector)
    assert isinstance(xdr.base, connectors.VersionedConnector)
    assert isinstance(intake.connectors["sentinel"], connectors.VersionedConnector)
    assert isinstance(intake.connectors["portal"], RemoteConnector)
    runtime = notebooks.current()
    assert runtime is not None
    assert runtime.mode == "baseline"
    assert runtime.host is None


async def test_notebooks_wrap_every_content_product(tmp_path: Path, secrets_file: Path) -> None:
    """Tier 0 stays code."""
    from vibesoar_connector_sdk import DevFileSecretsProvider

    loader = connectors.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=connectors.ConnectorSource.NOTEBOOKS,
        base_url=DEAD_WORLD,
        notebooks_dir=tmp_path,
    )
    suite = loader.suite()
    found = {c.connector_id: c for c in suite if hasattr(c, "connector_id")}
    assert isinstance(found["defender-endpoint"], NotebookConnector)
    assert not isinstance(found["cyberark"], NotebookConnector)
    runtime = notebooks.current()
    assert runtime is not None
    assert runtime.mode == "prod"
