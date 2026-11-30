"""``VIBESOAR_CONNECTOR_SOURCE=content-baseline`` reaches every API module that uses
connectors: the action catalog and health, JIT access and the firewall."""

from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from vibesoar_api import connector_runtime, demo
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

NOTHING_LISTENS = "http://127.0.0.1:1"
DEMO_EGRESS_ALLOWLIST_ENVIRONMENT = "local"
ANALYST = Principal(
    user_id="avogel",
    display_name="A. Vogel",
    roles=frozenset({Role.INCIDENT_RESPONDER}),
    group_ids=frozenset({"soc-l2"}),
    max_classification=Classification.CONFIDENTIAL,
)


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch, baseline_dir: Path, secrets_file: Path) -> None:
    monkeypatch.setattr(demo, "_suite", None)
    monkeypatch.setattr(demo, "_content", None)
    monkeypatch.setattr(actions_runtime, "_factories", [])
    monkeypatch.setattr(actions_runtime, "_registry", None)
    monkeypatch.setattr(access_runtime, "_factories", [])
    monkeypatch.setattr(firewall_gateway, "_registry", ConnectorRegistry())
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "http")
    monkeypatch.setenv("VIBESOAR_CONNECTOR_SOURCE", "content-baseline")
    monkeypatch.setenv("VIBESOAR_CONNECTOR_BASELINE_DIR", str(baseline_dir))
    monkeypatch.setenv("VIBESOAR_DEV_SECRETS_FILE", str(secrets_file))
    monkeypatch.setenv("VIBESOAR_MOCK_WORLD_URL", NOTHING_LISTENS)
    monkeypatch.setenv("VIBESOAR_ENVIRONMENT", DEMO_EGRESS_ALLOWLIST_ENVIRONMENT)
    monkeypatch.delenv("VIBESOAR_CONNECTOR_EGRESS_ALLOWLIST", raising=False)
    monkeypatch.setenv("VIBESOAR_ACCESS_REVOCATION_LOOP", "false")


async def _client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    app.dependency_overrides[get_principal] = lambda: ANALYST
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
            yield http


async def test_content_baseline_serves_the_catalog_firewall_and_jit() -> None:
    """An action without a definition here is not offered."""
    app = create_app()
    async for client in _client(app):
        actions = {a["id"] for a in (await client.get("/actions")).json()}
        assert {"endpoint.isolate", "pim.activate_role", "pam.checkout_account"} <= actions
        assert "firewall.update_policy" not in actions
        listed = (await client.get("/connectors")).json()
        assert len(listed) == len(MOCK_CLASSES)
        gateway = firewall_gateway.get_firewall_gateway()
        assert [r.connector_id for r in gateway.registry.runners()] == ["fortigate"]
        health = await gateway.registry.runner("fortigate").health()
        assert health.state.value == "down"
        assert "connector_unavailable" in (health.message or "")

    pam = await access_runtime.LazyRegistry()()
    assert {r.connector_id for r in pam.runners()} == {"defender-endpoint", "entra-pim", "cyberark"}
    content = {getattr(c, "connector_id", ""): c for c in demo.content_suite()}
    assert isinstance(content["defender-endpoint"], DeclarativeConnector)
    assert isinstance(content["cyberark"], RemoteConnector)
    assert not hasattr(demo, "remote_suite"), "no code client for a content product"
    version = connector_runtime.active_version("defender-endpoint")
    assert version is not None
    assert version.version == 1
