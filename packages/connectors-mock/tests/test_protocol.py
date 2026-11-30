import json
import secrets
from datetime import UTC, datetime
from pathlib import Path

import pytest

from vibesoar_connector_sdk import (
    Connector,
    ConnectorRegistry,
    ConnectorUnavailableError,
    DevFileSecretsProvider,
    DuplicateRegistrationError,
)
from vibesoar_connectors_mock import MOCK_CLASSES, MockSuite, build_suite
from vibesoar_connectors_mock.examples import EXAMPLE_ACTION_PARAMS, EXAMPLE_QUERIES
from vibesoar_contracts.enums import ConnectorState, EntityKind
from vibesoar_contracts.ids import entity_kind_of

PRODUCTS = {
    "defender-endpoint": "Microsoft Defender for Endpoint",
    "defender-office": "Microsoft Defender for Office 365",
    "fortigate": "Fortinet FortiGate",
    "fortinac": "Fortinet FortiNAC",
    "active-directory": "Microsoft Active Directory",
    "entra-id": "Microsoft Entra ID",
    "entra-pim": "Microsoft Entra Privileged Identity Management",
    "cyberark": "CyberArk Privileged Access Manager",
    "tenable": "Tenable Vulnerability Management",
    "anyrun": "ANY.RUN Interactive Sandbox",
    "threat-intel": "Threat Intelligence Platform",
    "citrix": "Citrix Virtual Apps and Desktops",
    "servicenow-cmdb": "ServiceNow CMDB",
}

DEMO_ACTIONS = {
    "isolate": "endpoint.isolate",
    "live response": "endpoint.live_response",
    "block IOC": "endpoint.block_ioc",
    "purge mail": "mail.purge",
    "reset password": "directory.reset_password",
    "revoke sessions": "entra.revoke_sessions",
    "add group member": "directory.add_group_member",
    "remove group member": "directory.remove_group_member",
    "push firewall object": "firewall.push_object",
    "start scan": "vuln.start_scan",
    "log off session": "citrix.logoff_session",
    "activate role": "pim.activate_role",
    "check out account": "pam.checkout_account",
    "start recorded session": "pam.start_recorded_session",
}
"""The demo actions named in VS-017, mapped to the catalog entries that implement them."""


def test_suite_has_all_products(suite: MockSuite) -> None:
    assert {mock.connector_id: mock.product for mock in suite.all()} == PRODUCTS
    assert len(MOCK_CLASSES) == len(PRODUCTS)
    assert {type(mock) for mock in suite.all()} == set(MOCK_CLASSES)


def test_every_mock_implements_the_protocol(suite: MockSuite) -> None:
    for mock in suite.all():
        assert isinstance(mock, Connector), mock.connector_id


async def test_all_mocks_register_with_unique_actions(suite: MockSuite) -> None:
    registry = ConnectorRegistry()
    await suite.register(registry)
    assert [r.connector_id for r in registry.runners()] == sorted(PRODUCTS)
    for definition in registry.catalog.definitions():
        assert definition.params_schema["type"] == "object"
    assert set(DEMO_ACTIONS.values()) <= {spec.id for spec in registry.catalog.specs()}


async def test_registering_a_mock_twice_is_refused(suite: MockSuite) -> None:
    registry = ConnectorRegistry()
    await suite.register(registry)
    with pytest.raises(DuplicateRegistrationError):
        await registry.register(build_suite().tenable)


async def test_examples_cover_the_whole_catalog(suite: MockSuite) -> None:
    actions: set[str] = set()
    queries: set[tuple[str, str]] = set()
    for mock in suite.all():
        description = await mock.describe()
        actions |= {spec.id for spec in description.actions}
        queries |= {(mock.connector_id, kind) for kind in description.query_kinds}
    assert set(EXAMPLE_ACTION_PARAMS) == actions
    assert set(EXAMPLE_QUERIES) == queries - {("tenable", "scan")}


async def test_destructive_actions_support_dry_run_and_limit_blast_radius(
    suite: MockSuite,
) -> None:
    for mock in suite.all():
        for spec in (await mock.describe()).actions:
            assert spec.supports_dry_run, spec.id
    isolate = next(
        s for s in (await suite.defender_endpoint.describe()).actions if s.id == "endpoint.isolate"
    )
    assert isolate.blast_radius_limit == 5


async def test_health_is_ok(registry: ConnectorRegistry) -> None:
    for runner in registry.runners():
        report = await runner.health()
        assert report.state is ConnectorState.OK


async def test_inventory_kinds_match_ids(registry: ConnectorRegistry) -> None:
    for runner in registry.runners():
        items = await runner.fetch_inventory()
        assert items, runner.connector_id
        for item in items:
            assert item.kind is EntityKind(entity_kind_of(item.entity_id))


async def test_inventory_is_a_copy(suite: MockSuite) -> None:
    items = await suite.defender_endpoint.fetch_inventory()
    items[0].attributes["isolationState"] = "tampered"
    again = await suite.defender_endpoint.fetch_inventory()
    assert again[0].attributes["isolationState"] == "NotIsolated"


async def test_baseline_has_no_events(suite: MockSuite) -> None:
    for mock in suite.all():
        assert await mock.fetch_events(datetime(2000, 1, 1, tzinfo=UTC)) == []


async def test_mocks_authenticate_through_the_secrets_provider(tmp_path: Path) -> None:
    token = secrets.token_urlsafe(24)
    path = tmp_path / "dev-secrets.json"
    path.write_text(json.dumps({"tenable/api-token": token}))
    provider = DevFileSecretsProvider(path)
    suite = build_suite(secrets=provider)
    registry = ConnectorRegistry(redactor=provider.redactor)
    await suite.register(registry)
    items = await registry.runner("tenable").fetch_inventory()
    assert token not in json.dumps([item.model_dump(mode="json") for item in items])
    with pytest.raises(ConnectorUnavailableError, match="SecretNotFoundError"):
        await registry.runner("fortigate").fetch_inventory()
