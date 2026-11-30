"""VIBESOAR_DEMO_CONNECTORS=mock wires the mock suite into the API process."""

from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from vibesoar_api import demo
from vibesoar_api.access import runtime as access_runtime
from vibesoar_api.actions_api import runtime as actions_runtime
from vibesoar_api.firewall import gateway as firewall_gateway
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_connector_sdk import ConnectorRegistry, SecretNotFoundError
from vibesoar_connectors_mock import MOCK_CLASSES, ensure_dev_secrets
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
    """Process-wide registries start empty and are restored afterwards."""
    monkeypatch.setattr(demo, "_suite", None)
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
async def test_mock_mode_serves_the_mock_catalog_health_firewall_and_pam(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One suite per process: every module talks to the same mock instances."""
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "mock")
    monkeypatch.setenv("VIBESOAR_ACCESS_REVOCATION_LOOP", "false")
    app = create_app()

    async for client in _client(app):
        actions = {a["id"] for a in (await client.get("/actions")).json()}
        connectors = {c["id"] for c in (await client.get("/connectors")).json()}
        assert {
            "endpoint.isolate",
            "firewall.update_policy",
            "firewall.push_object",
            "entra.require_mfa_reregistration",
            "pim.activate_role",
        } <= actions
        assert len(connectors) == len(MOCK_CLASSES)
        gateway = firewall_gateway.get_firewall_gateway()
        assert [r.connector_id for r in gateway.registry.runners()] == ["fortigate"]

    pam = await access_runtime.LazyRegistry()()
    assert {r.connector_id for r in pam.runners()} == {"defender-endpoint", "entra-pim", "cyberark"}

    assert demo.suite() is demo.suite()


@pytest.mark.usefixtures("isolated")
async def test_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "none")
    app = create_app()

    async for client in _client(app):
        assert (await client.get("/actions")).json() == []
        assert (await client.get("/connectors")).json() == []
    assert firewall_gateway.get_firewall_gateway().registry.runners() == []


@pytest.mark.usefixtures("isolated")
async def test_creating_apps_again_registers_the_suite_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "mock")
    create_app()
    create_app()

    assert len(actions_runtime._factories) == len(MOCK_CLASSES)
    assert len(access_runtime._factories) == 3


@pytest.mark.usefixtures("isolated")
async def test_mock_mode_uses_the_dev_secrets_file_and_the_seeded_world(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Bugs 1 and 2: the API's mocks authenticate with the dev file's local tokens and
    hold the seed's SEC-INC-48213 world (isolated laptop), like the worker's."""
    secrets_file = tmp_path / "dev-secrets.json"
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "mock")
    monkeypatch.setenv("VIBESOAR_ACCESS_REVOCATION_LOOP", "false")
    monkeypatch.setenv("VIBESOAR_DEV_SECRETS_FILE", str(secrets_file))
    app = create_app()
    mocks = demo.suite()
    assert "device:laptop-zh-0412" in mocks.defender_endpoint.isolated

    with pytest.raises(SecretNotFoundError):
        await mocks.defender_endpoint.health()
    ensure_dev_secrets(secrets_file)
    for mock in mocks.all():
        await mock.health()

    async for client in _client(app):
        states = {c["id"]: c["state"] for c in (await client.get("/connectors")).json()}
        assert len(states) == len(MOCK_CLASSES)
        assert set(states.values()) <= {"ok", "unknown"}, states
