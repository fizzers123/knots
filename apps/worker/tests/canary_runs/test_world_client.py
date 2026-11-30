"""LV-020: canaries reach the mock world's PROD tenant over its admin API (http mode)."""

import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from vibesoar_connector_sdk import ConnectorEvent, DevFileSecretsProvider
from vibesoar_connectors_mock.devsecrets import ensure_dev_secrets
from vibesoar_connectors_mock.remote import WorldAdmin
from vibesoar_connectors_mock.remote.wire import ADMIN_TOKEN_REF, PROD_TENANT
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_connectors_mock.suite import build_suite
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker.canary import runtime
from vibesoar_worker.canary.injector import (
    DEFAULT_TENANT,
    UnavailableInjector,
    WorldInjector,
)
from vibesoar_worker.canary.world import AdminWorldClient

AT = datetime(2026, 10, 30, 8, 0, tzinfo=UTC)


def test_canaries_inject_into_the_prod_tenant() -> None:
    assert DEFAULT_TENANT == PROD_TENANT == "prod"


async def test_events_reach_the_source_of_the_prod_world(tmp_path: Path) -> None:
    secrets_file = tmp_path / "dev-secrets.json"
    admin_file = tmp_path / "mock-world-admin.json"
    ensure_dev_secrets(secrets_file)
    ensure_world_secrets(secrets_file, admin_file)
    provider = DevFileSecretsProvider(secrets_file)
    admin_provider = DevFileSecretsProvider(admin_file)
    sources = build_sources(generate=False)
    worlds = Worlds(World(PROD_TENANT, build_suite(), sources, "inventory", "off"))
    app = create_app(
        MockWorldSettings(), secrets_provider=provider, admin_secrets=admin_provider, worlds=worlds
    )
    admin = WorldAdmin("http://mock-world", admin_provider, transport=httpx.ASGITransport(app=app))
    injector = WorldInjector(AdminWorldClient(admin))
    event = ConnectorEvent(
        id="canary-test-0001",
        kind="alert",
        occurred_at=AT,
        entity_ids=["device:canary-01.example"],
        payload={"title": "KNOTS canary"},
    )
    await injector.inject("defender-xdr", [event])
    [stored] = await sources.defender_xdr.fetch_events(AT.replace(hour=7))
    assert (stored.id, stored.kind, stored.occurred_at) == (event.id, "alert", AT)
    assert stored.entity_ids == event.entity_ids
    assert stored.payload == event.payload
    await admin.aclose()


async def test_the_runtime_builds_the_admin_client_from_the_admin_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LR-6: the canaries read the admin token from its own file, never the connectors'. An
    admin token in the connectors' file (an older setup) is not picked up."""
    runtime.set_world_client(None)
    settings = runtime.RuntimeSettings(
        demo_connectors="http", mock_world_admin_secrets_file=tmp_path / "none.json"
    )
    assert isinstance(await runtime.build_injector(settings), UnavailableInjector)
    secrets_file = tmp_path / "dev-secrets.json"
    secrets_file.write_text(json.dumps({ADMIN_TOKEN_REF: "misplaced-" + "a" * 32}))
    monkeypatch.setenv("VIBESOAR_DEV_SECRETS_FILE", str(secrets_file))
    settings = runtime.RuntimeSettings(
        demo_connectors="http", mock_world_admin_secrets_file=tmp_path / "none.json"
    )
    assert isinstance(await runtime.build_injector(settings), UnavailableInjector)
    admin_file = tmp_path / "mock-world-admin.json"
    ensure_world_secrets(tmp_path / "connectors.json", admin_file)
    settings = runtime.RuntimeSettings(
        demo_connectors="http", mock_world_admin_secrets_file=admin_file
    )
    try:
        injector = await runtime.build_injector(settings)
        assert isinstance(injector, WorldInjector)
    finally:
        runtime.set_world_client(None)
