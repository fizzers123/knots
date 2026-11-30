"""The API's loader: the active versions' connectors for ``content`` (the default since the
cut-over, CN-021), the baseline definitions for ``content-baseline``, JIT's products on
code, definitions only and never scripts (K4), fail closed (CG18)."""

from contextlib import AbstractAsyncContextManager
from pathlib import Path

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api import connector_runtime
from vibesoar_connector_sdk import (
    Connector,
    ConnectorError,
    ConnectorRegistry,
    DevFileSecretsProvider,
)
from vibesoar_connector_sdk.broker import DeclarativeConnector, EgressPolicy
from vibesoar_connectors_mock import MOCK_CLASSES
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS
from vibesoar_connectors_mock.remote import RemoteConnector
from vibesoar_contracts.connector_content import (
    ConnectorLoadRefusal,
    ConnectorLoadStatus,
    ConnectorProcessKind,
)

WORLD_URL = "http://mock-world"
EGRESS = EgressPolicy(["mock-world"])
CONTENT = connector_runtime.ConnectorSource.CONTENT_BASELINE


class Recorder(httpx.AsyncBaseTransport):
    """Counts requests and answers 503: nothing here must reach a product."""

    def __init__(self) -> None:
        self.requests = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        return httpx.Response(503)


def _loader(
    secrets_file: Path,
    root: Path,
    source: connector_runtime.ConnectorSource = CONTENT,
    transport: httpx.AsyncBaseTransport | None = None,
) -> connector_runtime.ConnectorLoader:
    return connector_runtime.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=source,
        base_url=WORLD_URL,
        baseline_dir=root,
        egress=EGRESS,
        transport=transport,
    )


def _by_id(found: list[Connector]) -> dict[str, Connector]:
    return {str(getattr(c, "connector_id", "")): c for c in found}


def test_content_builds_the_active_versions_connectors(
    secrets_file: Path, baseline_dir: Path
) -> None:
    """Building the connectors loads no version yet."""
    from vibesoar_api.connector_runtime.activation import ActiveConnector, ApiActivationRuntime

    def no_database() -> AbstractAsyncContextManager[AsyncSession]:
        raise AssertionError("building the connectors reads no table")

    runtime = ApiActivationRuntime(
        sessions=no_database, secrets=DevFileSecretsProvider(secrets_file), base_url=WORLD_URL
    )
    built = connector_runtime.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=connector_runtime.ConnectorSource.CONTENT,
        base_url=WORLD_URL,
        baseline_dir=baseline_dir,
        runtime=runtime,
    )
    suite = built.suite()
    assert list(_by_id(suite)) == [cls.connector_id for cls in MOCK_CLASSES]
    for connector_id, connector in _by_id(suite).items():
        code = connector_id in {"cyberark", "entra-pim"}
        assert isinstance(connector, RemoteConnector if code else ActiveConnector), connector_id
    assert built.outcomes() == []
    assert built.version_of("defender-endpoint") is None


def test_the_default_source_is_notebooks(monkeypatch: pytest.MonkeyPatch) -> None:
    """NB-060: notebooks by default, content is the rollback; the code client is gone."""
    monkeypatch.delenv("VIBESOAR_CONNECTOR_SOURCE", raising=False)
    assert connector_runtime.RuntimeSettings(_env_file=None).connector_source is (
        connector_runtime.ConnectorSource.NOTEBOOKS
    )
    monkeypatch.setenv("VIBESOAR_CONNECTOR_SOURCE", "code")
    with pytest.raises(ValueError, match="connector_source"):
        connector_runtime.RuntimeSettings(_env_file=None)


def test_content_baseline_keeps_jit_on_code(secrets_file: Path, baseline_dir: Path) -> None:
    built = _loader(secrets_file, baseline_dir)
    suite = _by_id(built.suite())
    assert list(suite) == [cls.connector_id for cls in MOCK_CLASSES]
    assert isinstance(suite["defender-endpoint"], DeclarativeConnector)
    assert isinstance(suite["cyberark"], RemoteConnector)
    assert isinstance(suite["entra-pim"], RemoteConnector)
    assert isinstance(suite["fortigate"], connector_runtime.UnavailableConnector)
    assert built.suite()[0] is built.suite()[0], "built once per loader"

    outcomes = {o.connector_id: o for o in built.outcomes()}
    endpoint = outcomes["defender-endpoint"]
    assert endpoint.status is ConnectorLoadStatus.LOADED
    assert endpoint.process_kind is ConnectorProcessKind.API
    assert endpoint.version is not None
    assert endpoint.version.version == 1
    assert outcomes["fortigate"].refusal is ConnectorLoadRefusal.UNREADABLE
    connector_runtime.activate(built)
    assert connector_runtime.active_version("defender-endpoint") == endpoint.version
    assert connector_runtime.active_version("cyberark") is None


async def test_the_api_never_runs_a_script(secrets_file: Path, scripted_dir: Path) -> None:
    """K4: a definition with a script loads (the catalog needs its contract), but the API
    refuses to execute the script; nothing is sent."""
    recorder = Recorder()
    built = _loader(secrets_file, scripted_dir, transport=recorder)
    endpoint = _by_id(built.suite())["defender-endpoint"]
    assert isinstance(endpoint, DeclarativeConnector)
    registry = ConnectorRegistry()
    runner = await registry.register(endpoint)
    spec = registry.catalog.get("endpoint.isolate")
    params = spec.parse_params(EXAMPLE_ACTION_PARAMS["endpoint.isolate"])
    for dry_run in (True, False):
        with pytest.raises(ConnectorError, match="definition_unsupported"):
            await runner.execute(spec, params, dry_run=dry_run, idempotency_key="cn014-api-1")
    assert recorder.requests == 0


async def test_a_refused_definition_is_never_called(secrets_file: Path, baseline_dir: Path) -> None:
    path = baseline_dir / "defender-endpoint" / "connector.yaml"
    path.write_text(
        path.read_text().replace("{ request: action }", "{ request: action, riskClass: low }", 1)
    )
    recorder = Recorder()
    built = _loader(secrets_file, baseline_dir, transport=recorder)
    endpoint = _by_id(built.suite())["defender-endpoint"]
    assert isinstance(endpoint, connector_runtime.UnavailableConnector)
    assert endpoint.code == "risk_below_floor"
    runner = await ConnectorRegistry().register(endpoint)
    assert runner.description.actions == []
    with pytest.raises(ConnectorError, match="connector_unavailable"):
        await runner.query("device", {"deviceId": "device:laptop-zh-0412"})
    assert recorder.requests == 0


def test_production_without_an_allowlist_calls_no_content_connector(
    secrets_file: Path, baseline_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("VIBESOAR_ENVIRONMENT", raising=False)
    monkeypatch.delenv("VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST", raising=False)
    built = connector_runtime.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=CONTENT,
        base_url=WORLD_URL,
        baseline_dir=baseline_dir,
    )
    suite = _by_id(built.suite())
    endpoint = suite["defender-endpoint"]
    assert isinstance(endpoint, connector_runtime.UnavailableConnector)
    assert endpoint.code == "egress_denied"
    assert isinstance(suite["cyberark"], RemoteConnector)


def test_the_instance_resolver_derives_todays_instance() -> None:
    instance = connector_runtime.resolve_instance("defender-endpoint", base_url=WORLD_URL)
    assert instance.base_url == WORLD_URL
    assert instance.attributes == {"tenant": "prod"}
    assert instance.secret_refs == {"api-token": "defender-endpoint/api-token"}
    assert "defender-endpoint/api-token" not in repr(instance)
    with pytest.raises(connector_runtime.CodeConnectorError):
        connector_runtime.resolve_instance("cyberark", base_url=WORLD_URL)


@pytest.mark.parametrize("tenant", ["", "../prod", "PROD", "prod\nx"])
def test_an_invalid_tenant_is_refused(secrets_file: Path, baseline_dir: Path, tenant: str) -> None:
    """The code clients refuse it as before; the content connector is unavailable."""
    with pytest.raises(ValueError, match="invalid tenant id"):
        connector_runtime.resolve_instance("defender-endpoint", base_url=WORLD_URL, tenant=tenant)
    recorder = Recorder()
    built = connector_runtime.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=CONTENT,
        base_url=WORLD_URL,
        baseline_dir=baseline_dir,
        egress=EGRESS,
        transport=recorder,
        tenant=tenant,
    )
    with pytest.raises(ValueError, match="invalid tenant id"):
        built.code_connectors()
    endpoint = built._build("defender-endpoint")
    assert isinstance(endpoint, connector_runtime.UnavailableConnector)
    assert endpoint.code == "instance_invalid"
    assert recorder.requests == 0
