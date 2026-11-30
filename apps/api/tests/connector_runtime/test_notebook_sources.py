"""NB-022, ND17: ``VIBESOAR_CONNECTOR_SOURCE`` gains ``notebooks`` and ``notebooks-baseline``.
Every content product the API calls becomes a kernel bridge over today's definition
(``content`` or ``content-baseline``); ``cyberark`` and ``entra-pim`` stay code (K3); the
shipped requests notebooks (``capabilities/``, written here from ``connectors/``) decide
which sources are asked through a kernel."""

import json
import os
from collections.abc import Mapping
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from typing import Final
from uuid import uuid4

import httpx
import pytest
import structlog
from fastapi import FastAPI
from pydantic import JsonValue as PydanticJson
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api import connector_runtime, demo
from vibesoar_api.access import runtime as access_runtime
from vibesoar_api.actions_api import runtime as actions_runtime
from vibesoar_api.connector_runtime import kernel_bridge
from vibesoar_api.connector_runtime.kernel_bridge import (
    KernelBridgeConnector,
    NotebookUnavailableError,
    Route,
    RouteRefused,
)
from vibesoar_api.firewall import gateway as firewall_gateway
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_connector_sdk import ConnectorError, ConnectorRegistry, DevFileSecretsProvider
from vibesoar_connector_sdk.broker import DeclarativeConnector, EgressPolicy
from vibesoar_connectors_mock.remote import RemoteConnector
from vibesoar_contracts.enums import Classification, Role
from vibesoar_layers.calls import CallResult, CallStatus
from vibesoar_worker.kernels.tick import TickAnswer, TickOutcome, TickStatus

from .notebook_folders import requests_sources, write_capabilities

WORLD_URL: Final = "http://mock-world"
NOTHING_LISTENS: Final = "http://127.0.0.1:1"
EGRESS: Final = EgressPolicy(["mock-world"])
NOTEBOOKS: Final = connector_runtime.ConnectorSource.NOTEBOOKS
BASELINE: Final = connector_runtime.ConnectorSource.NOTEBOOKS_BASELINE
ROW: Final[dict[str, PydanticJson]] = {
    "date": "2026-11-06",
    "time": "09:12:00",
    "srcip": "192.0.2.41",
    "dstip": "203.0.113.47",
    "dstport": 443,
    "policyid": 88,
}


class Product(httpx.AsyncBaseTransport):
    """The mock world's answers: health only; records every path that reached it."""

    def __init__(self) -> None:
        self.paths: list[str] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.paths.append(request.url.path)
        if request.url.path.endswith("/health"):
            return httpx.Response(200, json={"state": "ok", "message": "fine"})
        return httpx.Response(503)


class Ticks:
    """The kernel calls: a traffic row from the requests kernel, every call recorded."""

    def __init__(self) -> None:
        self.kernels: list[str] = []

    async def query(
        self,
        kernel_id: str,
        params: Mapping[str, PydanticJson],
        timeout: float,  # noqa: ASYNC109 - the call's deadline
    ) -> CallResult | str:
        self.kernels.append(kernel_id)
        outcome = TickOutcome(
            kernel_id,
            TickStatus.DONE,
            number=1,
            answer=TickAnswer(records=[ROW], refs=("sha-1",), truncated=False),
        )
        return CallResult(
            call_id=uuid4(), status=CallStatus.ANSWERED, answer={"tick": outcome.to_json()}
        )


@pytest.fixture
def capabilities(tmp_path: Path) -> Path:
    return write_capabilities(tmp_path / "capabilities")


def loader(
    secrets_file: Path,
    notebooks_dir: Path,
    *,
    ticks: Ticks,
    product: Product,
    source: connector_runtime.ConnectorSource = BASELINE,
    runtime: "connector_runtime.activation.ApiActivationRuntime | None" = None,
) -> connector_runtime.ConnectorLoader:
    return connector_runtime.ConnectorLoader(
        DevFileSecretsProvider(secrets_file),
        source=source,
        base_url=WORLD_URL,
        baseline_dir=connector_runtime.DEFAULT_BASELINE_DIR,
        egress=EGRESS,
        transport=product,
        notebooks_dir=notebooks_dir,
        kernel_client=ticks,
        runtime=runtime,
    )


def by_id(found: list[object]) -> dict[str, object]:
    return {str(getattr(c, "connector_id", "")): c for c in found}


@pytest.mark.parametrize("value", ["notebooks", "notebooks-baseline"])
def test_the_switch_takes_the_notebook_sources(
    monkeypatch: pytest.MonkeyPatch, value: str, tmp_path: Path
) -> None:
    monkeypatch.setenv("VIBESOAR_CONNECTOR_SOURCE", value)
    monkeypatch.setenv("VIBESOAR_NOTEBOOKS_BASELINE_DIR", str(tmp_path))
    settings = connector_runtime.RuntimeSettings()
    assert settings.connector_source.value == value
    assert settings.notebooks_baseline_dir == tmp_path
    assert demo.DemoSettings().connector_source.value == value
    built = connector_runtime.ConnectorLoader.from_settings(
        DevFileSecretsProvider(tmp_path / "none.json"), settings
    )
    assert built.source.value == value


def test_the_default_is_notebooks_since_nb060(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VIBESOAR_CONNECTOR_SOURCE", raising=False)
    assert connector_runtime.RuntimeSettings(_env_file=None).connector_source.value == "notebooks"


async def test_every_content_product_is_a_bridge_and_jit_stays_code(
    secrets_file: Path, capabilities: Path
) -> None:
    ticks, product = Ticks(), Product()
    built = loader(secrets_file, capabilities, ticks=ticks, product=product)
    found = by_id(list(built.suite()))
    assert isinstance(found["cyberark"], RemoteConnector)
    assert isinstance(found["entra-pim"], RemoteConnector)
    bridges = {cid: c for cid, c in found.items() if isinstance(c, KernelBridgeConnector)}
    assert set(bridges) == set(found) - {"cyberark", "entra-pim"}
    assert all(isinstance(b.definition, DeclarativeConnector) for b in bridges.values())
    assert built.optional() == [], "the baselines offer no lakehouse (as content-baseline)"
    version = built.version_of("defender-endpoint")
    assert version is not None
    assert version.version == 1

    routes = kernel_bridge.DirectoryRequestsCatalog(capabilities).routes()
    assert set(routes) == requests_sources(capabilities)
    assert all(isinstance(r, Route) for r in routes.values())
    assert {"fortigate", "defender-endpoint", "active-directory", "entra-id"} <= set(routes)


async def test_a_routed_query_asks_the_kernel_and_health_the_product(
    secrets_file: Path, capabilities: Path
) -> None:
    ticks, product = Ticks(), Product()
    built = loader(secrets_file, capabilities, ticks=ticks, product=product)
    registry = ConnectorRegistry()
    for connector in built.suite():
        await registry.register(connector)
    gateway = firewall_gateway.FirewallGateway(registry, "fortigate")
    traffic = await gateway.traffic(limit=10)
    assert [r.policyid for r in traffic.rows] == [88]
    assert ticks.kernels == ["requests:fortigate"]
    assert product.paths == [], "the query sent nothing from the API"
    health = await registry.runner("fortigate").health()
    assert health.state.value == "ok"
    assert product.paths == ["/fortigate/api/v2/health"], "broker-direct (ND7)"
    assert ticks.kernels == ["requests:fortigate"]
    assert "firewall.update_policy" in registry.catalog, "actions stay on the definition"


async def test_a_requests_notebook_the_folder_refuses_makes_only_its_source_unavailable(
    secrets_file: Path, capabilities: Path
) -> None:
    broken = capabilities / "detection" / "bronze/bronze-defender-endpoint-requests.ipynb"
    document = json.loads(broken.read_text())
    document["metadata"]["knots"]["queryKinds"].append("not_a_kind")
    broken.write_text(json.dumps(document))
    routes = kernel_bridge.DirectoryRequestsCatalog(capabilities).routes()
    assert routes["defender-endpoint"] == RouteRefused("defender-endpoint")
    assert isinstance(routes["fortigate"], Route)

    ticks, product = Ticks(), Product()
    built = loader(secrets_file, capabilities, ticks=ticks, product=product)
    edr = built.bridge("defender-endpoint")
    with pytest.raises(NotebookUnavailableError, match="notebook_invalid"):
        await edr.query("device", {"deviceId": "device:laptop-zh-0412"})
    assert ticks.kernels == []
    assert product.paths == [], "no fallback to the definition (CG18)"


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file whatever its mode")
def test_an_unreadable_requests_notebook_makes_only_its_source_unavailable(
    capabilities: Path,
) -> None:
    folder = capabilities / "detection" / "bronze"
    unreadable = folder / "bronze-defender-endpoint-requests.ipynb"
    siblings = sorted(
        p.stem.removeprefix("bronze-").removesuffix("-requests")
        for p in folder.glob("bronze-*-requests.ipynb")
        if p != unreadable
    )
    assert siblings, "the detection folder has another requests notebook"
    unreadable.chmod(0o200)
    with structlog.testing.capture_logs() as logs:
        routes = kernel_bridge.DirectoryRequestsCatalog(capabilities).routes()
    assert routes["defender-endpoint"] == RouteRefused("defender-endpoint")
    assert all(isinstance(routes[s], Route) for s in siblings)
    assert any(
        e["event"] == "kernel_bridge.file_unreadable"
        and e["path"] == "capabilities/detection/bronze/bronze-defender-endpoint-requests.ipynb"
        for e in logs
    )


async def test_without_capabilities_the_definitions_answer_and_it_says_so(
    secrets_file: Path, tmp_path: Path
) -> None:
    """The definition asks the product (HTTP 503 there), with its retries."""
    ticks, product = Ticks(), Product()
    built = loader(secrets_file, tmp_path / "missing", ticks=ticks, product=product)
    with structlog.testing.capture_logs() as logs:
        routes = kernel_bridge.DirectoryRequestsCatalog(tmp_path / "missing").routes()
    assert routes == {}
    assert any(e["event"] == "kernel_bridge.baseline_missing" for e in logs)
    with pytest.raises(ConnectorError):
        await built.bridge("fortigate").query("traffic_log", {"limit": 5})
    assert ticks.kernels == []
    assert set(product.paths) == {"/fortigate/api/v2/query/traffic_log"}


async def test_notebooks_bridges_the_active_versions_and_the_lakehouse(
    secrets_file: Path, capabilities: Path
) -> None:
    """exabeam (FT-021) is optional, through its PROD intake version only; taxii-cti
    (AN-032) and taxii-cti-publish (AN-034) are optional too, and the API never executes
    the publisher's action."""
    from vibesoar_api.connector_runtime.activation import ActiveConnector, ApiActivationRuntime

    def no_database() -> AbstractAsyncContextManager[AsyncSession]:
        raise AssertionError("building the bridges reads no table")

    runtime = ApiActivationRuntime(
        sessions=no_database, secrets=DevFileSecretsProvider(secrets_file), base_url=WORLD_URL
    )
    ticks, product = Ticks(), Product()
    built = loader(
        secrets_file, capabilities, ticks=ticks, product=product, source=NOTEBOOKS, runtime=runtime
    )
    found = by_id(list(built.suite()))
    edr = found["defender-endpoint"]
    assert isinstance(edr, KernelBridgeConnector)
    assert isinstance(edr.definition, ActiveConnector)
    assert isinstance(found["cyberark"], RemoteConnector)
    lakehouse = built.optional()
    assert [getattr(c, "connector_id", None) for c in lakehouse] == [
        "databricks-lakehouse",
        "exabeam",
        "taxii-cti",
        "taxii-cti-publish",
    ]
    assert all(isinstance(c, KernelBridgeConnector) for c in lakehouse)
    assert built.bridge("defender-endpoint") is edr, "one bridge per product"
    assert isinstance(built.requests_catalog(), kernel_bridge.DatabaseRequestsCatalog)
    with pytest.raises(KeyError):
        built.bridge("cyberark")


ANALYST: Final = Principal(
    user_id="avogel",
    display_name="A. Vogel",
    roles=frozenset({Role.INCIDENT_RESPONDER}),
    group_ids=frozenset({"soc-l2"}),
    max_classification=Classification.CONFIDENTIAL,
)


@pytest.fixture
def wired(monkeypatch: pytest.MonkeyPatch, capabilities: Path, secrets_file: Path) -> Ticks:
    ticks = Ticks()
    monkeypatch.setattr(demo, "_suite", None)
    monkeypatch.setattr(demo, "_content", None)
    monkeypatch.setattr(actions_runtime, "_factories", [])
    monkeypatch.setattr(actions_runtime, "_registry", None)
    monkeypatch.setattr(access_runtime, "_factories", [])
    monkeypatch.setattr(firewall_gateway, "_registry", ConnectorRegistry())
    monkeypatch.setattr(kernel_bridge, "_client", ticks)
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "http")
    monkeypatch.setenv("VIBESOAR_CONNECTOR_SOURCE", "notebooks-baseline")
    monkeypatch.setenv("VIBESOAR_NOTEBOOKS_BASELINE_DIR", str(capabilities))
    monkeypatch.delenv("VIBESOAR_CONNECTOR_BASELINE_DIR", raising=False)
    monkeypatch.setenv("VIBESOAR_DEV_SECRETS_FILE", str(secrets_file))
    monkeypatch.setenv("VIBESOAR_MOCK_WORLD_URL", NOTHING_LISTENS)
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "local")
    monkeypatch.delenv("VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST", raising=False)
    monkeypatch.setenv("VIBESOAR_ACCESS_REVOCATION_LOOP", "false")
    return ticks


async def test_notebooks_baseline_serves_the_catalog_firewall_and_jit(wired: Ticks) -> None:
    ticks = wired
    app: FastAPI = create_app()
    app.dependency_overrides[get_principal] = lambda: ANALYST
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
            actions = {a["id"] for a in (await http.get("/actions")).json()}
            assert {"endpoint.isolate", "firewall.update_policy", "pam.checkout_account"} <= (
                actions
            )
        gateway = firewall_gateway.get_firewall_gateway()
        runner = gateway.registry.runner("fortigate")
        assert [r.policyid for r in (await gateway.traffic(limit=5)).rows] == [88]
        assert ticks.kernels == ["requests:fortigate"]
        health = await runner.health()
        assert health.state.value == "down", "the product is not reachable: broker-direct"
        assert ticks.kernels == ["requests:fortigate"]
    pam = await access_runtime.LazyRegistry()()
    assert {r.connector_id for r in pam.runners()} == {"defender-endpoint", "entra-pim", "cyberark"}
    content = by_id(list(demo.content_suite()))
    assert isinstance(content["defender-endpoint"], KernelBridgeConnector)
    assert isinstance(content["cyberark"], RemoteConnector)
