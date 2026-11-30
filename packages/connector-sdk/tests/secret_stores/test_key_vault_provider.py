"""FT-060: the Azure Key Vault provider against the fake Key Vault and its Entra ID."""

import logging
import time

import pytest

from vibesoar_connector_sdk import (
    REDACTED,
    ConnectorUnavailableError,
    SecretNotFoundError,
    SecretsProvider,
)
from vibesoar_connector_sdk.secret_stores import (
    AzureKeyVaultSecretsProvider,
    SecretAccessDeniedError,
    SecretsProviderUnavailableError,
    secret_name,
)
from vibesoar_connectors_mock.secret_stores import KeyVaultFault

from .conftest import CLIENT, TENANT, KeyVaultWorld, fake, write


@pytest.fixture(autouse=True)
def _debug_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)


def logged(caplog: pytest.LogCaptureFixture) -> str:
    return caplog.text + " ".join(str(vars(record)) for record in caplog.records)


def assert_nothing_leaked(world: KeyVaultWorld, *texts: str) -> None:
    for text in texts:
        for value in (*world.values.values(), world.client_secret):
            assert value not in text


async def test_found_with_one_token_and_every_value_redacted(
    key_vault_world: KeyVaultWorld, caplog: pytest.LogCaptureFixture
) -> None:
    provider = key_vault_world.provider()
    value = key_vault_world.values["fortigate/api-token"]

    secret = await provider.get("fortigate/api-token")
    other = await provider.get("defender-endpoint/client-secret")

    assert secret.get_secret_value() == value
    assert other.get_secret_value() == key_vault_world.values["defender-endpoint/client-secret"]
    assert key_vault_world.issuer.issued == 1
    assert provider.redactor.redact_text(f"x{value}y") == f"x{REDACTED}y"
    assert provider.redactor.redact_text(key_vault_world.client_secret) == REDACTED
    assert "secrets provider token issued" in caplog.text
    assert_nothing_leaked(key_vault_world, repr(secret), repr(provider), logged(caplog))


def test_satisfies_the_protocol(key_vault_world: KeyVaultWorld) -> None:
    provider: SecretsProvider = key_vault_world.provider()
    assert provider.redactor is not None


async def test_an_unknown_secret_is_not_found(key_vault_world: KeyVaultWorld) -> None:
    with pytest.raises(SecretNotFoundError, match="'tenable/api-token' not found") as info:
        await key_vault_world.provider().get("tenable/api-token")
    assert not isinstance(info.value, SecretAccessDeniedError)


async def test_an_application_without_get_permission_is_denied(
    key_vault_world: KeyVaultWorld, caplog: pytest.LogCaptureFixture
) -> None:
    """Key Vault's free text never passes into the error."""
    key_vault_world.vault.grant(CLIENT, frozenset())
    with pytest.raises(
        SecretAccessDeniedError, match=r"HTTP 403 \(Forbidden/AccessDenied\)"
    ) as info:
        await key_vault_world.provider().get("fortigate/api-token")
    assert isinstance(info.value, SecretNotFoundError)
    key_vaults_free_text = "does not have"
    assert key_vaults_free_text not in str(info.value)
    assert_nothing_leaked(key_vault_world, str(info.value), logged(caplog))


async def test_a_disabled_secret_is_denied(key_vault_world: KeyVaultWorld) -> None:
    key_vault_world.vault.disable("fortigate--api-token")
    with pytest.raises(SecretAccessDeniedError, match="Forbidden/SecretDisabled"):
        await key_vault_world.provider().get("fortigate/api-token")


async def test_a_wrong_client_secret_is_a_refused_token_request(
    key_vault_world: KeyVaultWorld, caplog: pytest.LogCaptureFixture
) -> None:
    write(key_vault_world.client_secret_file, fake("wrong-client-secret"))
    with pytest.raises(SecretAccessDeniedError, match=r"HTTP 401, invalid_client") as info:
        await key_vault_world.provider().get("fortigate/api-token")
    assert "AADSTS" not in str(info.value)
    assert_nothing_leaked(key_vault_world, str(info.value), logged(caplog))


async def test_an_expired_token_is_fetched_again_once(key_vault_world: KeyVaultWorld) -> None:
    """A token revoked or expired early makes Key Vault answer 401."""
    provider = key_vault_world.provider(cache_seconds=0)
    await provider.get("fortigate/api-token")
    key_vault_world.issuer.expire_tokens()

    secret = await provider.get("fortigate/api-token")

    assert secret.get_secret_value() == key_vault_world.values["fortigate/api-token"]
    assert key_vault_world.issuer.issued == 2


async def test_the_token_is_refreshed_before_it_expires(key_vault_world: KeyVaultWorld) -> None:
    provider = key_vault_world.provider(cache_seconds=0)
    await provider.get("fortigate/api-token")
    key_vault_world.clock.advance(3599 - 400)
    await provider.get("fortigate/api-token")
    assert key_vault_world.issuer.issued == 1
    into_the_last_five_minutes_before_the_expiry = 150
    key_vault_world.clock.advance(into_the_last_five_minutes_before_the_expiry)
    await provider.get("fortigate/api-token")
    assert key_vault_world.issuer.issued == 2


async def test_another_tenants_token_is_unauthorized(key_vault_world: KeyVaultWorld) -> None:
    """The vault belongs to another tenant than the one the token was issued for.

    The provider retries once with a fresh token, then gives up."""
    key_vault_world.vault.tenant_id = "22222222-2222-4222-8222-22222222c0de"
    with pytest.raises(SecretAccessDeniedError, match=r"HTTP 401 \(Unauthorized\)"):
        await key_vault_world.provider().get("fortigate/api-token")
    assert key_vault_world.issuer.issued == 2


async def test_a_rotated_value_is_picked_up_within_the_cache_maximum_age(
    key_vault_world: KeyVaultWorld,
) -> None:
    provider = key_vault_world.provider(cache_seconds=20)
    first = key_vault_world.values["fortigate/api-token"]
    await provider.get("fortigate/api-token")
    rotated = fake("fortigate-token-v2")
    key_vault_world.vault.set_secret("fortigate--api-token", rotated)

    key_vault_world.clock.advance(19)
    assert (await provider.get("fortigate/api-token")).get_secret_value() == first
    key_vault_world.clock.advance(1)
    assert (await provider.get("fortigate/api-token")).get_secret_value() == rotated
    assert key_vault_world.vault.reads == 2
    assert provider.redactor.redact_text(f"{first}{rotated}") == f"{REDACTED}{REDACTED}"


async def test_a_hanging_vault_times_out_as_unavailable(key_vault_world: KeyVaultWorld) -> None:
    key_vault_world.vault.fault = KeyVaultFault.HANG
    started = time.monotonic()
    with pytest.raises(SecretsProviderUnavailableError, match="read timed out") as info:
        await key_vault_world.provider(timeout=0.2).get("fortigate/api-token")
    assert time.monotonic() - started < 2
    assert isinstance(info.value, ConnectorUnavailableError)


@pytest.mark.parametrize(
    ("fault", "status"), [(KeyVaultFault.THROTTLED, 429), (KeyVaultFault.SERVER_ERROR, 500)]
)
async def test_throttling_and_errors_are_unavailable(
    key_vault_world: KeyVaultWorld, fault: KeyVaultFault, status: int
) -> None:
    key_vault_world.vault.fault = fault
    with pytest.raises(SecretsProviderUnavailableError, match=f"HTTP {status}"):
        await key_vault_world.provider().get("fortigate/api-token")


@pytest.mark.parametrize(
    ("reference", "name"),
    [
        ("fortigate/api-token", "fortigate--api-token"),
        ("audit/checkpoint-hmac-key-2027", "audit--checkpoint-hmac-key-2027"),
        ("a/b/c", "a--b--c"),
    ],
)
def test_references_map_one_to_one_onto_key_vault_names(reference: str, name: str) -> None:
    assert secret_name(reference) == name


@pytest.mark.parametrize(
    "reference", ["fortigate", "a--b/c", "a/b_c", "a/b.c", "-a/b", "a/b-", "a/" + "x" * 130]
)
async def test_a_reference_key_vault_cannot_name_never_reaches_it(
    key_vault_world: KeyVaultWorld, reference: str
) -> None:
    with pytest.raises(SecretNotFoundError, match="cannot be named in Azure Key Vault"):
        await key_vault_world.provider().get(reference)
    assert key_vault_world.issuer.issued == 0


def test_settings_are_validated(key_vault_world: KeyVaultWorld) -> None:
    def build(vault_url: str = "https://kv-knots.vault.example", tenant: str = TENANT) -> object:
        return AzureKeyVaultSecretsProvider(
            vault_url,
            tenant_id=tenant,
            client_id=CLIENT,
            client_secret_file=key_vault_world.client_secret_file,
        )

    assert "kv-knots.vault.example" in repr(build())
    with pytest.raises(ValueError, match="NFR-09"):
        build("http://kv-knots.vault.example")
    with pytest.raises(ValueError, match="tenant id"):
        build(tenant="../common")
