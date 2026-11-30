"""Collection through the SDK runners: degradation and boundary validation."""

from collections.abc import Mapping
from datetime import datetime
from pathlib import Path

import httpx
import pytest

from vibesoar_connector_sdk import (
    ActionParams,
    ConnectorDescription,
    ConnectorEvent,
    ConnectorRegistry,
    DevFileSecretsProvider,
    ExecutionResult,
    HealthReport,
    InventoryItem,
    PermanentConnectorError,
    QueryResult,
)
from vibesoar_connector_sdk.http import HttpPolicy
from vibesoar_connectors_mock import FailureMode, ensure_dev_secrets
from vibesoar_connectors_mock.entra_id import EntraIdMock
from vibesoar_connectors_mock.remote import connect_suite, world_transport
from vibesoar_connectors_mock.sources import build_sources
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.base import JsonValue
from vibesoar_mockworld.app import create_app
from vibesoar_mockworld.devsecrets import ensure_world_secrets
from vibesoar_mockworld.settings import MockWorldSettings
from vibesoar_mockworld.world import World, Worlds
from vibesoar_worker.ueba import Collector, DirectoryUnavailableError, UebaSources

from .fakes import NOW, QueryConnector, demo_suite, hr_source


async def test_reads_users_sign_ins_and_malware_from_the_mocks() -> None:
    suite = await demo_suite()
    registry = ConnectorRegistry()
    for connector in (suite.active_directory, suite.entra_id, suite.defender_endpoint):
        await registry.register(connector)
    observations = await Collector(registry).collect(NOW)

    assert {u.user_id: u.department for u in observations.users}["jmeier"] == "Finance ZH"
    assert observations.sign_ins is not None
    assert [(s.user_id, s.success) for s in observations.sign_ins] == [("jmeier", False)]
    assert observations.malware_alerts is not None
    assert [(a.user_id, a.device_name) for a in observations.malware_alerts] == [
        ("jmeier", "LAPTOP-ZH-0412")
    ]
    assert observations.file_activity is None
    assert observations.hr_signals is None
    assert observations.degraded == []


async def test_a_failing_source_degrades_only_its_factors() -> None:
    suite = await demo_suite()
    suite.entra_id.inject_failure(FailureMode.SERVER_ERROR)
    registry = ConnectorRegistry()
    for connector in (suite.active_directory, suite.entra_id, suite.defender_endpoint):
        await registry.register(connector)
    observations = await Collector(registry).collect(NOW)
    assert observations.sign_ins is None
    assert observations.malware_alerts is not None
    assert observations.degraded == ["entra-id"]


async def test_an_invalid_hr_payload_is_rejected_as_a_whole() -> None:
    suite = await demo_suite()
    registry = ConnectorRegistry()
    await registry.register(suite.active_directory)
    await registry.register(
        hr_source([{"userId": "jmeier", "kind": "gossip", "effectiveFrom": "2026-10-01"}])
    )
    observations = await Collector(registry).collect(NOW)
    assert observations.hr_signals is None
    assert observations.degraded == ["hr-system"]


async def test_without_a_directory_nothing_is_scored() -> None:
    registry = ConnectorRegistry()
    await registry.register(QueryConnector("hr-system", {"hr_signals": []}))
    with pytest.raises(DirectoryUnavailableError):
        await Collector(registry).collect(NOW)


async def test_a_failing_directory_stops_the_run() -> None:
    suite = await demo_suite()
    suite.active_directory.inject_failure(FailureMode.UNREACHABLE)
    registry = ConnectorRegistry()
    await registry.register(suite.active_directory)
    with pytest.raises(DirectoryUnavailableError):
        await Collector(registry).collect(NOW)


async def test_configured_ids_override_discovery() -> None:
    suite = await demo_suite()
    registry = ConnectorRegistry()
    await registry.register(suite.active_directory)
    await registry.register(hr_source([]))
    observations = await Collector(registry, UebaSources(hr="other-hr")).collect(NOW)
    assert observations.hr_signals is None
    assert observations.degraded == []


async def _with_on_premises_admin() -> MockSuite:
    """The demo after the replay, plus a privileged AD account that is not synced to Entra
    ID (as ``da-ops-07`` of SEC-INC-48267 in the live world)."""
    suite = await demo_suite()
    suite.active_directory.add_user(
        "da-ops-07", "Domain admin (operations 07)", "IT Operations", "Privileged account"
    )
    return suite


async def test_an_account_entra_does_not_hold_does_not_degrade_entra() -> None:
    suite = await _with_on_premises_admin()
    registry = ConnectorRegistry()
    for connector in (suite.active_directory, suite.entra_id, suite.defender_endpoint):
        await registry.register(connector)
    observations = await Collector(registry).collect(NOW)

    assert observations.degraded == []
    assert observations.sign_ins is not None
    assert [(s.user_id, s.success) for s in observations.sign_ins] == [("jmeier", False)]
    assert observations.sign_in_accounts is not None
    assert "jmeier" in observations.sign_in_accounts
    assert "da-ops-07" not in observations.sign_in_accounts
    assert "da-ops-07" in {u.user_id for u in observations.users}


async def test_not_found_for_an_account_entra_listed_still_degrades() -> None:
    suite = await demo_suite()
    registry = ConnectorRegistry()
    await registry.register(suite.active_directory)
    await registry.register(_ForgetfulEntra(suite.entra_id))
    observations = await Collector(registry).collect(NOW)
    assert observations.sign_ins is None
    assert observations.sign_in_accounts is None
    assert observations.degraded == ["entra-id"]


class _ForgetfulEntra:
    """Entra ID that lists its users but answers "not found" for their sign-ins."""

    def __init__(self, inner: EntraIdMock) -> None:
        self._inner = inner
        self.connector_id = inner.connector_id

    async def describe(self) -> ConnectorDescription:
        return await self._inner.describe()

    async def health(self) -> HealthReport:
        return await self._inner.health()

    async def fetch_events(self, since: datetime) -> list[ConnectorEvent]:
        return await self._inner.fetch_events(since)

    async def fetch_inventory(self) -> list[InventoryItem]:
        return await self._inner.fetch_inventory()

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        msg = "HTTP 404 (not_found)"
        raise PermanentConnectorError(msg)

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        return await self._inner.execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )


async def _world_registry(
    suite: MockSuite, tmp_path: Path, *, url: str = "http://mock-world"
) -> ConnectorRegistry:
    """The mock world's PROD tenant serving ``suite``, read by the remote connectors."""
    secrets_file = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(secrets_file)
    admin_file = tmp_path / "mock-world-admin.json"
    ensure_world_secrets(secrets_file, admin_file)
    provider = DevFileSecretsProvider(secrets_file)
    worlds = Worlds(World("prod", suite, build_sources(generate=False), "inventory", "off"))
    app = create_app(
        MockWorldSettings(),
        secrets_provider=provider,
        admin_secrets=DevFileSecretsProvider(admin_file),
        worlds=worlds,
    )
    asgi = httpx.ASGITransport(app=app) if url == "http://mock-world" else None
    policy = HttpPolicy(timeout_seconds=1.0, max_retries=0)
    registry = ConnectorRegistry(redactor=provider.redactor)
    remote = connect_suite(world_transport(url, provider, policy=policy, transport=asgi))
    for connector_id in ("active-directory", "entra-id", "defender-endpoint"):
        await registry.register(remote.get(connector_id))
    return registry


async def test_over_http_entra_is_ok_with_an_account_it_does_not_hold(tmp_path: Path) -> None:
    suite = await _with_on_premises_admin()
    registry = await _world_registry(suite, tmp_path)
    observations = await Collector(registry).collect(NOW)

    assert observations.degraded == []
    assert observations.sign_ins is not None
    assert [(s.user_id, s.success) for s in observations.sign_ins] == [("jmeier", False)]
    assert observations.sign_in_accounts is not None
    assert "da-ops-07" not in observations.sign_in_accounts


async def test_over_http_a_real_entra_outage_still_degrades_entra(tmp_path: Path) -> None:
    suite = await _with_on_premises_admin()
    suite.entra_id.inject_failure(FailureMode.SERVER_ERROR)
    registry = await _world_registry(suite, tmp_path)
    observations = await Collector(registry).collect(NOW)

    assert observations.sign_ins is None
    assert observations.sign_in_accounts is None
    assert observations.degraded == ["entra-id"]
    other_sources_still_count = observations.malware_alerts is not None
    assert other_sources_still_count


async def test_over_http_an_unreachable_world_stops_the_run(tmp_path: Path) -> None:
    registry = await _world_registry(await demo_suite(), tmp_path, url="http://127.0.0.1:1")
    with pytest.raises(DirectoryUnavailableError):
        await Collector(registry).collect(NOW)
