"""The admin API through ``WorldAdmin``: tenants, inject, plant, reset."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from vibesoar_connector_sdk import DevFileSecretsProvider, PermanentConnectorError
from vibesoar_connectors_mock import MockSuite, demo
from vibesoar_connectors_mock.remote import InjectEvent
from vibesoar_connectors_mock.remote.wire import ADMIN_TOKEN_REF
from vibesoar_connectors_mock.sources import SourceSuite
from vibesoar_mockworld import planting
from vibesoar_mockworld.world import World, Worlds, build_world

from .conftest import serve, tokens

START = datetime(2026, 10, 28, 9, 0, tzinfo=UTC)


@pytest.fixture
def planters() -> Iterator[None]:
    before = planting.names()
    yield
    for name in planting.names():
        if name not in before:
            planting.unregister(name)


def _event(event_id: str, at: datetime) -> InjectEvent:
    return InjectEvent(
        product="defender-xdr",
        kind="alert",
        payload={"id": event_id, "title": "Test alert", "severity": "low"},
        at=at,
        event_id=event_id,
    )


async def test_a_tenant_is_an_isolated_copy(provider: DevFileSecretsProvider) -> None:
    """Neither an event nor a change (an action) in the tenant reaches PROD; deleting a
    tenant that is gone already is not an error."""
    served = serve(provider)
    tenant = await served.admin.create_tenant(label="scenario-run")
    assert tenant.kind == "test"
    assert tenant.baseline == "inventory"
    assert tenant.signals == "off"
    at = datetime.now(UTC) - timedelta(minutes=1)

    await served.admin.inject(tenant.tenant_id, [_event("t-1", at)])

    in_tenant = await served.admin.sources(tenant.tenant_id).get("defender-xdr").fetch_events(at)
    in_prod = await served.admin.sources().get("defender-xdr").fetch_events(at)
    assert [e.id for e in in_tenant] == ["t-1"]
    assert in_prod == []
    remote = served.admin.suite(tenant.tenant_id).get("defender-endpoint")
    spec = next(s for s in (await remote.describe()).actions if s.id == "endpoint.isolate")
    params = spec.parse_params({"deviceIds": [demo.LAPTOP], "comment": "test"})
    await remote.execute(spec.id, params, dry_run=False, idempotency_key="k-1")
    assert demo.LAPTOP in served.worlds.get(tenant.tenant_id).suite.defender_endpoint.isolated
    assert demo.LAPTOP not in served.worlds.prod.suite.defender_endpoint.isolated

    ids = [t.tenant_id for t in await served.admin.tenants()]
    assert ids == ["prod", tenant.tenant_id]
    await served.admin.delete_tenant(tenant.tenant_id)
    await served.admin.delete_tenant(tenant.tenant_id)
    assert [t.tenant_id for t in await served.admin.tenants()] == ["prod"]
    with pytest.raises(PermanentConnectorError, match=r"HTTP 404 \(tenant_not_found\)"):
        await served.admin.inject(tenant.tenant_id, [_event("t-2", at)])


async def test_a_demo_tenant_holds_the_seeded_incident(provider: DevFileSecretsProvider) -> None:
    served = serve(provider)
    tenant = await served.admin.create_tenant(baseline="demo")
    device = (
        await served.admin.suite(tenant.tenant_id)
        .get("defender-endpoint")
        .query("device", {"deviceId": demo.LAPTOP})
    )
    assert device.items[0]["isolationState"] == "Isolated"


async def test_prod_cannot_be_deleted_and_tenants_are_bounded(
    provider: DevFileSecretsProvider,
) -> None:
    served = serve(provider)
    with pytest.raises(PermanentConnectorError, match=r"HTTP 409 \(conflict\)"):
        await served.admin.delete_tenant("prod")
    for _ in range(16):
        await served.admin.create_tenant()
    with pytest.raises(PermanentConnectorError, match=r"HTTP 409 \(tenant_limit\)"):
        await served.admin.create_tenant()


def test_idle_tenants_expire() -> None:
    clock = {"now": 0.0}
    worlds = Worlds(
        build_world("prod", "inventory", "off"), ttl_seconds=60, clock=lambda: clock["now"]
    )
    tenant = worlds.create("inventory", "off")
    clock["now"] = 59
    assert worlds.get(tenant.tenant_id) is tenant
    clock["now"] = 120
    with pytest.raises(KeyError):
        worlds.get(tenant.tenant_id)
    assert worlds.get("prod") is worlds.prod


async def test_inject_validates_before_publishing(provider: DevFileSecretsProvider) -> None:
    served = serve(provider)
    at = datetime.now(UTC) - timedelta(minutes=1)
    with pytest.raises(PermanentConnectorError, match=r"HTTP 422 \(unknown_product\)"):
        await served.admin.inject(
            "prod", [_event("ok-1", at), InjectEvent(product="no-such-product", kind="x")]
        )
    assert await served.admin.sources().get("defender-xdr").fetch_events(at) == []
    await served.admin.inject("prod", [_event("dup", at)])
    with pytest.raises(PermanentConnectorError, match=r"HTTP 409 \(conflict\)"):
        await served.admin.inject("prod", [_event("dup", at)])
    with pytest.raises(ValueError, match="must not start with"):
        InjectEvent(product="portal", kind="k", payload={"@knots.event": {}})


async def test_inject_into_a_connector_emits_its_event(provider: DevFileSecretsProvider) -> None:
    served = serve(provider)
    at = datetime.now(UTC) - timedelta(minutes=1)
    await served.admin.inject(
        "prod",
        [
            InjectEvent(
                product="defender-office",
                kind="mail_delivered",
                payload={"subject": "Test"},
                at=at,
                event_id="mdo-1",
                target="connector",
            )
        ],
    )
    events = await served.admin.suite().get("defender-office").fetch_events(at)
    assert [e.id for e in events] == ["mdo-1"]
    assert await served.admin.sources().get("defender-office").fetch_events(at) == []


async def test_plant_runs_the_registered_planter(
    provider: DevFileSecretsProvider, planters: None
) -> None:
    """Planting the same story twice is a conflict."""
    del planters
    served = serve(provider)
    assert "selftest" in await served.admin.planters()

    result = await served.admin.plant("selftest", START)
    assert result.start == START
    events = await served.admin.sources().get("defender-xdr").fetch_events(START)
    assert [e.id for e in events] == ["selftest-20261028T090000"]
    with pytest.raises(PermanentConnectorError, match=r"HTTP 409 \(conflict\)"):
        await served.admin.plant("selftest", START)

    calls: list[str] = []

    async def plant_async(suite: MockSuite, sources: SourceSuite, start: datetime) -> None:
        del sources
        calls.append(f"{suite.defender_endpoint.connector_id}@{start:%H:%M}")

    planting.register("async-story", plant_async)
    tenant = await served.admin.create_tenant()
    await served.admin.plant("async-story", START, tenant_id=tenant.tenant_id)
    assert calls == ["defender-endpoint@09:00"]

    with pytest.raises(PermanentConnectorError, match=r"HTTP 404 \(unknown_story\)"):
        await served.admin.plant("no-such-story", START)


async def test_a_failing_planter_is_a_500_without_its_message(
    provider: DevFileSecretsProvider, admin_file: Path, planters: None
) -> None:
    del planters

    def broken(suite: MockSuite, sources: SourceSuite, start: datetime) -> None:
        msg = "secret detail"
        raise RuntimeError(msg)

    planting.register("broken", broken)
    served = serve(provider)
    async with served.http() as client:
        values = tokens(admin_file)
        response = await client.post(
            "/_world/plant",
            json={"storyId": "broken", "start": START.isoformat()},
            headers={"Authorization": f"Bearer {values[ADMIN_TOKEN_REF]}"},
        )
    assert response.status_code == 500
    assert "secret detail" not in response.text
    assert response.json()["error"]["message"] == "RuntimeError"


def test_the_registry_refuses_bad_and_duplicate_names(planters: None) -> None:
    del planters
    with pytest.raises(ValueError, match="already registered"):
        planting.register("selftest", planting.plant_selftest)
    with pytest.raises(ValueError, match="invalid planter name"):
        planting.register("Bad Name", planting.plant_selftest)
    planting.register("selftest", planting.plant_selftest, replace=True)


def test_entry_points_install_their_planters(
    planters: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    del planters

    def install(register: planting.Register) -> None:
        register("from-entry-point", planting.plant_selftest)

    class Point:
        name = "demo-stories"

        def load(self) -> object:
            return install

    monkeypatch.setattr(planting, "entry_points", lambda group: [Point()])
    assert planting.load_entry_points() == ["demo-stories"]
    assert "from-entry-point" in planting.names()


async def test_reset_gives_prod_a_fresh_world(provider: DevFileSecretsProvider) -> None:
    served = serve(provider)
    at = datetime.now(UTC) - timedelta(minutes=1)
    await served.admin.inject("prod", [_event("before-reset", at)])
    tenant = await served.admin.create_tenant()

    info = await served.admin.reset(baseline="demo", signals="off")

    assert info.kind == "prod"
    assert info.baseline == "demo"
    assert await served.admin.sources().get("defender-xdr").fetch_events(at) == []
    assert demo.LAPTOP in served.worlds.prod.suite.defender_endpoint.isolated
    assert tenant.tenant_id in [t.tenant_id for t in await served.admin.tenants()]
    assert isinstance(served.worlds.prod, World)
