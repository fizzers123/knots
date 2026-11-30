"""LV-020: scenario runs on a TEST tenant of the mock world over HTTP (``HttpWorld``)."""

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from vibesoar_connector_sdk import (
    ConnectorRegistry,
    DevFileSecretsProvider,
    PermanentConnectorError,
)
from vibesoar_connectors_mock.devsecrets import ensure_dev_secrets
from vibesoar_connectors_mock.remote import WorldAdmin
from vibesoar_connectors_mock.remote.wire import PROD_TENANT, SCENARIO_TOKEN_REF, InjectEvent
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_connectors_mock.suite import build_suite
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker.flows.scenarios import (
    WORLD_ENV,
    HttpWorld,
    InProcessWorld,
    ScenarioRunError,
    child_environment,
    scenario_world,
)

AT = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)


def _admin(tmp_path: Path) -> tuple[WorldAdmin, Worlds]:
    """The world as a scenario child sees it: the connectors' file (with the scenario
    token), never the admin token's own file."""
    secrets_file = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(secrets_file)
    ensure_world_secrets(secrets_file, tmp_path / "mock-world-admin.json")
    provider = DevFileSecretsProvider(secrets_file)
    admin_provider = DevFileSecretsProvider(tmp_path / "mock-world-admin.json")
    worlds = Worlds(World(PROD_TENANT, build_suite(), build_sources(generate=False), "demo", "off"))
    app = create_app(
        MockWorldSettings(), secrets_provider=provider, admin_secrets=admin_provider, worlds=worlds
    )
    return WorldAdmin("http://mock-world", provider, transport=httpx.ASGITransport(app=app)), worlds


async def test_a_tenant_holds_only_what_the_scenario_injects(tmp_path: Path) -> None:
    """Deleting a tenant that is gone already is not an error."""
    admin, worlds = _admin(tmp_path)
    world = HttpWorld(admin)
    tenant = await world.create_tenant(lambda: AT)
    assert tenant.id != PROD_TENANT
    await world.inject(
        tenant, "sentinel", "alert", {"AlertName": "x"}, at=AT, event_id="scenario-x-00"
    )
    sentinel = tenant.sources()["sentinel"]
    [event] = await sentinel.fetch_events(AT.replace(hour=8))
    assert event.id == "scenario-x-00"
    assert await worlds.prod.sources.sentinel.fetch_events(AT.replace(hour=8)) == []
    registry = ConnectorRegistry()
    await tenant.register_products(registry)
    assert registry.runner("defender-endpoint") is not None
    with pytest.raises(ScenarioRunError, match="UnknownProduct"):
        await world.inject(tenant, "no-such-product", "x", {}, at=AT, event_id="scenario-x-01")
    await world.delete_tenant(tenant)
    await world.delete_tenant(tenant)
    await asyncio.sleep(0)
    await world.admin.aclose()
    await admin.aclose()


async def test_the_scenario_world_uses_the_scenario_token_and_never_prod(
    tmp_path: Path,
) -> None:
    """LR-6: a scenario child holds no admin token; its credential cannot touch PROD, and
    the tenant's own tokens, not the PROD connector tokens, read the tenant."""
    admin, worlds = _admin(tmp_path)
    world = HttpWorld(admin)
    assert world.admin.token_ref == SCENARIO_TOKEN_REF
    tenant = await world.create_tenant(lambda: AT)
    created = worlds.peek(tenant.id)
    assert created is not None
    assert created.owner == "scenario"
    with pytest.raises(PermanentConnectorError, match="HTTP 403"):
        await world.admin.reset()
    with pytest.raises(ValueError, match="never reaches PROD"):
        await world.admin.inject(PROD_TENANT, [InjectEvent(product="sentinel", kind="alert")])
    await world.delete_tenant(tenant)
    await world.admin.aclose()


def test_the_world_follows_the_demo_connectors(tmp_path: Path) -> None:
    assert isinstance(scenario_world({}), InProcessWorld)
    assert isinstance(scenario_world({"VIBESOAR_DEMO_CONNECTORS": "mock"}), InProcessWorld)
    chosen = scenario_world(
        {
            "VIBESOAR_DEMO_CONNECTORS": "http",
            "VIBESOAR_MOCK_WORLD_URL": "http://127.0.0.1:8010",
            "VIBESOAR_DEV_SECRETS_FILE": str(tmp_path / "dev-secrets.json"),
        }
    )
    assert isinstance(chosen, HttpWorld)


def test_a_child_gets_the_world_settings_but_no_database(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "http")
    monkeypatch.setenv("VIBESOAR_MOCK_WORLD_URL", "http://mock-world:8010")
    monkeypatch.setenv("VIBESOAR_DEV_SECRETS_FILE", "/run/vibesoar/secrets/dev-secrets.json")
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", "postgresql://not-for-children@127.0.0.1/x")
    env = child_environment()
    assert set(WORLD_ENV) <= set(env)
    assert "VIBESOAR_DATABASE_URL" not in env


def test_a_child_gets_no_admin_token_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """LR-6: the canaries' admin token file is the worker's alone; a scenario child gets
    the connectors' file (scenario token) and never the admin file's path."""
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "http")
    monkeypatch.setenv("VIBESOAR_DEV_SECRETS_FILE", "/run/vibesoar/secrets/dev-secrets.json")
    monkeypatch.setenv(
        "VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE",
        "/run/vibesoar/mock-world-admin/mock-world-admin.json",
    )
    env = child_environment()
    assert "VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE" not in env
    assert not any("mock-world-admin" in value for value in env.values())
