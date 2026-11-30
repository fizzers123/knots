"""VIBESOAR_DEMO_CONNECTORS=http: the API reaches the mock world over HTTP (LV-010).

With the mock world down the API still starts and serves its pages: the catalog and the
connector list come from local descriptions, and only connector calls degrade (NFR-12).
Since the cut-over (CN-021) the content products are reached through their definitions;
these tests take the shipped baseline (``content-baseline``), which needs no database
(``tests/connector_runtime`` covers the active versions of ``content``).
"""

from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import FastAPI

from vibesoar_api import demo
from vibesoar_api.access import runtime as access_runtime
from vibesoar_api.actions_api import runtime as actions_runtime
from vibesoar_api.firewall import gateway as firewall_gateway
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connector_sdk.broker import DeclarativeConnector
from vibesoar_connectors_mock import MOCK_CLASSES
from vibesoar_connectors_mock.remote import RemoteConnector
from vibesoar_contracts.enums import Classification, Role

ANALYST = Principal(
    user_id="avogel",
    display_name="A. Vogel",
    roles=frozenset({Role.INCIDENT_RESPONDER}),
    group_ids=frozenset({"soc-l2"}),
    max_classification=Classification.CONFIDENTIAL,
)


@pytest.fixture
def isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    """No demo suite yet, in the ``local`` environment of the demo egress allowlist."""
    monkeypatch.setattr(demo, "_suite", None)
    monkeypatch.setattr(demo, "_content", None)
    monkeypatch.setenv("VIBESOAR_CONNECTOR_SOURCE", "content-baseline")
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", "local")
    monkeypatch.delenv("VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST", raising=False)
    monkeypatch.setattr(actions_runtime, "_factories", [])
    monkeypatch.setattr(actions_runtime, "_registry", None)
    monkeypatch.setattr(access_runtime, "_factories", [])
    monkeypatch.setattr(firewall_gateway, "_registry", ConnectorRegistry())


async def _client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    app.dependency_overrides[get_principal] = lambda: ANALYST
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
            yield http


@pytest.mark.usefixtures("isolated")
async def test_http_mode_serves_the_catalog_while_the_world_is_down(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The mock world's URL is a port nothing listens on; http mode keeps no in-process
    mocks."""
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "http")
    monkeypatch.setenv("VIBESOAR_MOCK_WORLD_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("VIBESOAR_ACCESS_REVOCATION_LOOP", "false")
    app = create_app()

    async for client in _client(app):
        actions = await client.get("/actions")
        connectors = await client.get("/connectors")
        assert actions.status_code == 200
        assert {"endpoint.isolate", "firewall.update_policy", "pim.activate_role"} <= {
            a["id"] for a in actions.json()
        }
        assert connectors.status_code == 200
        assert len(connectors.json()) == len(MOCK_CLASSES)
        gateway = firewall_gateway.get_firewall_gateway()
        assert [r.connector_id for r in gateway.registry.runners()] == ["fortigate"]
        health = await gateway.registry.runner("fortigate").health()
        assert health.state.value == "down"

    pam = await access_runtime.LazyRegistry()()
    assert {r.connector_id for r in pam.runners()} == {"defender-endpoint", "entra-pim", "cyberark"}
    remote = demo.content_suite()
    assert remote is demo.content_suite()
    for connector in remote:
        code = getattr(connector, "connector_id", "") in {"cyberark", "entra-pim"}
        assert isinstance(connector, RemoteConnector if code else DeclarativeConnector)
    assert demo._suite is None
