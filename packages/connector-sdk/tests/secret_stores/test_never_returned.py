"""FT-060, NFR-08 and NFR-12 with an external provider behind the runner.

What a connector returns reaches the database and the API only through the runner, which
redacts with the provider's redactor: a connector that echoes the token it got from Vault or
Key Vault still cannot hand it out. A provider outage degrades the one context section, not
the ticket.
"""

import json

import pytest

from vibesoar_connector_sdk import (
    REDACTED,
    CircuitBreaker,
    ConnectorRegistry,
    ConnectorUnavailableError,
    PermanentConnectorError,
    SecretsProvider,
    fetch_context_section,
)
from vibesoar_connector_sdk.runner import ConnectorRunner
from vibesoar_connector_sdk.testing import DeviceTargets, FakeConnector
from vibesoar_connectors_mock.secret_stores import VaultFault
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import ContextSectionKind, ContextStatus

from .conftest import KeyVaultWorld, VaultWorld


async def registered(provider: SecretsProvider) -> tuple[ConnectorRegistry, ConnectorRunner]:
    registry = ConnectorRegistry(
        redactor=provider.redactor,
        breaker_factory=lambda: CircuitBreaker(failure_threshold=5),
        call_timeout_seconds=2.0,
    )
    connector = FakeConnector(
        secrets=provider,
        secret_reference="fortigate/api-token",  # noqa: S106 - a reference
        leak_secret=True,
    )
    return registry, await registry.register(connector)


async def assert_redacted(provider: SecretsProvider, token: str) -> None:
    registry, runner = await registered(provider)
    spec = registry.catalog.get("fake.isolate_device")
    result = await runner.execute(
        spec, DeviceTargets(device_ids=["device:d0"]), dry_run=False, idempotency_key="key-0001"
    )
    query = await runner.query("device", {"deviceId": "device:d0"})
    dumped = json.dumps(
        [
            result.model_dump(mode="json"),
            query.model_dump(mode="json"),
            runner.status().model_dump(mode="json"),
        ]
    )
    assert token not in dumped
    assert REDACTED in dumped


async def test_a_token_from_vault_never_leaves_the_runner(vault_world: VaultWorld) -> None:
    await assert_redacted(vault_world.provider(), vault_world.values["fortigate/api-token"])


async def test_a_token_from_key_vault_never_leaves_the_runner(
    key_vault_world: KeyVaultWorld,
) -> None:
    await assert_redacted(key_vault_world.provider(), key_vault_world.values["fortigate/api-token"])


async def test_a_provider_outage_degrades_one_section_and_is_retryable(
    vault_world: VaultWorld,
) -> None:
    """A sealed vault is transient for the action: the queue retries the run."""
    vault_world.vault.fault = VaultFault.SEALED
    registry, runner = await registered(vault_world.provider())
    spec = registry.catalog.get("fake.isolate_device")

    with pytest.raises(ConnectorUnavailableError):
        await runner.execute(
            spec,
            DeviceTargets(device_ids=["device:d0"]),
            dry_run=False,
            idempotency_key="key-0002",
        )

    async def endpoint(r: ConnectorRunner) -> dict[str, JsonValue]:
        found = await r.query("device", {"deviceId": "device:d0"})
        return {"items": len(found.items)}

    section = await fetch_context_section(ContextSectionKind.ENDPOINT, runner, endpoint)
    assert section.status is ContextStatus.DEGRADED
    assert "vault" in (section.message or "")
    for value in (*vault_world.values.values(), *vault_world.credentials):
        assert value not in (section.message or "")


async def test_a_refused_grant_is_permanent_and_redacted(vault_world: VaultWorld) -> None:
    vault_world.vault.revoke_secret_id("knots-worker", vault_world.credentials[1])
    registry, runner = await registered(vault_world.provider())
    spec = registry.catalog.get("fake.isolate_device")

    with pytest.raises(PermanentConnectorError, match="login refused") as refused:
        await runner.execute(
            spec,
            DeviceTargets(device_ids=["device:d0"]),
            dry_run=False,
            idempotency_key="key-0003",
        )
    for value in (*vault_world.values.values(), *vault_world.credentials):
        assert value not in str(refused.value)
