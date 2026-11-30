"""FT-060: the Vault KV v2 provider against the Vault-API mock."""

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
    SecretAccessDeniedError,
    SecretsProviderUnavailableError,
    VaultKvSecretsProvider,
)
from vibesoar_connectors_mock.secret_stores import VaultFault

from .conftest import TOKEN_MAX_TTL, TOKEN_TTL, VaultWorld, fake, write


@pytest.fixture(autouse=True)
def _debug_logs(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)


def logged(caplog: pytest.LogCaptureFixture) -> str:
    """Every record with its extra fields, not only the message."""
    return caplog.text + " ".join(str(vars(record)) for record in caplog.records)


def assert_nothing_leaked(world: VaultWorld, *texts: str) -> None:
    for text in texts:
        for value in (*world.values.values(), *world.credentials):
            assert value not in text


async def test_found_registers_the_value_and_logs_in_once(
    vault_world: VaultWorld, caplog: pytest.LogCaptureFixture
) -> None:
    """The bootstrap credentials are redacted too."""
    provider = vault_world.provider()
    value = vault_world.values["fortigate/api-token"]

    secret = await provider.get("fortigate/api-token")
    other = await provider.get("defender-endpoint/client-secret")

    assert secret.get_secret_value() == value
    assert other.get_secret_value() == vault_world.values["defender-endpoint/client-secret"]
    assert vault_world.vault.counters.logins == 1
    assert provider.redactor.redact_text(f"Bearer {value}") == f"Bearer {REDACTED}"
    for credential in vault_world.credentials:
        assert provider.redactor.redact_text(credential) == REDACTED
    assert "secrets provider logged in" in caplog.text
    assert_nothing_leaked(vault_world, repr(secret), repr(provider), logged(caplog))


def test_satisfies_the_protocol(vault_world: VaultWorld) -> None:
    provider: SecretsProvider = vault_world.provider()
    assert provider.redactor is not None


async def test_a_missing_path_key_or_deleted_version_is_not_found(
    vault_world: VaultWorld, caplog: pytest.LogCaptureFixture
) -> None:
    provider = vault_world.provider()

    with pytest.raises(SecretNotFoundError, match="'fortigate/no-such-key' not found") as key:
        await provider.get("fortigate/no-such-key")
    assert not isinstance(key.value, SecretAccessDeniedError)

    vault_world.vault.delete_latest("knots/defender-endpoint")
    with pytest.raises(SecretNotFoundError, match="not found") as deleted:
        await provider.get("defender-endpoint/client-secret")
    assert not isinstance(deleted.value, SecretAccessDeniedError)
    assert_nothing_leaked(vault_world, str(key.value), str(deleted.value), logged(caplog))


async def test_a_path_outside_the_policy_is_denied(
    vault_world: VaultWorld, caplog: pytest.LogCaptureFixture
) -> None:
    """Callers that degrade on a missing secret degrade the same way on a refusal. The
    provider tries once more with a fresh login, then refuses."""
    provider = vault_world.provider()
    with pytest.raises(SecretAccessDeniedError, match="denied") as denied:
        await provider.get("cyberark/api-token")
    assert isinstance(denied.value, SecretNotFoundError)
    assert not isinstance(denied.value, ConnectorUnavailableError)
    assert vault_world.vault.counters.logins == 2
    assert_nothing_leaked(vault_world, str(denied.value), logged(caplog))


async def test_a_wrong_secret_id_is_a_refused_login(
    vault_world: VaultWorld, caplog: pytest.LogCaptureFixture
) -> None:
    write(vault_world.secret_id_file, "00000000-0000-4000-8000-000000000000")
    with pytest.raises(SecretAccessDeniedError, match=r"login refused \(HTTP 400\)") as refused:
        await vault_world.provider().get("fortigate/api-token")
    assert_nothing_leaked(vault_world, str(refused.value), logged(caplog))


@pytest.mark.parametrize("content", ["", "two words"])
async def test_an_unusable_credential_file_names_the_setting_only(
    vault_world: VaultWorld, content: str
) -> None:
    write(vault_world.role_id_file, content)
    with pytest.raises(SecretsProviderUnavailableError, match="VIBESOAR_VAULT_ROLE_ID_FILE"):
        await vault_world.provider().get("fortigate/api-token")
    vault_world.role_id_file.unlink()
    with pytest.raises(SecretsProviderUnavailableError, match="cannot be read") as missing:
        await vault_world.provider().get("fortigate/api-token")
    assert str(vault_world.role_id_file) not in str(missing.value)


async def test_the_token_is_renewed_before_its_lease_ends(vault_world: VaultWorld) -> None:
    provider = vault_world.provider(cache_seconds=0)
    await provider.get("fortigate/api-token")
    past_two_thirds_within_the_lease = TOKEN_TTL * 0.7
    vault_world.clock.advance(past_two_thirds_within_the_lease)

    await provider.get("fortigate/api-token")

    assert vault_world.vault.counters.renewals == 1
    assert vault_world.vault.counters.logins == 1


async def test_an_expired_token_is_replaced_by_a_new_login(vault_world: VaultWorld) -> None:
    provider = vault_world.provider(cache_seconds=0)
    await provider.get("fortigate/api-token")
    vault_world.clock.advance(TOKEN_TTL + 1)

    secret = await provider.get("fortigate/api-token")

    assert secret.get_secret_value() == vault_world.values["fortigate/api-token"]
    assert vault_world.vault.counters.logins == 2
    assert vault_world.vault.counters.renewals == 0


async def test_a_revoked_token_logs_in_again_once(vault_world: VaultWorld) -> None:
    provider = vault_world.provider(cache_seconds=0)
    await provider.get("fortigate/api-token")
    vault_world.vault.revoke_tokens()

    await provider.get("fortigate/api-token")

    assert vault_world.vault.counters.logins == 2


async def test_at_the_maximum_ttl_renewal_gives_way_to_a_login(vault_world: VaultWorld) -> None:
    provider = vault_world.provider(cache_seconds=0)
    await provider.get("fortigate/api-token")
    renewals_until_the_max_ttl_caps_the_lease = 4
    for _ in range(renewals_until_the_max_ttl_caps_the_lease):
        vault_world.clock.advance(TOKEN_TTL * 0.7)
        await provider.get("fortigate/api-token")
    assert vault_world.clock.now - 10_000 > TOKEN_MAX_TTL
    assert vault_world.vault.counters.renewals >= 2
    assert vault_world.vault.counters.logins == 2


async def test_a_rotated_secret_id_file_is_used_at_the_next_login(
    vault_world: VaultWorld,
) -> None:
    provider = vault_world.provider(cache_seconds=0)
    await provider.get("fortigate/api-token")
    old = vault_world.credentials[1]
    new = vault_world.vault.new_secret_id("knots-worker")
    write(vault_world.secret_id_file, new)
    vault_world.vault.revoke_secret_id("knots-worker", old)
    vault_world.vault.revoke_tokens()

    await provider.get("fortigate/api-token")

    assert vault_world.vault.counters.logins == 2
    assert provider.redactor.redact_text(new) == REDACTED


async def test_a_rotated_value_is_picked_up_within_the_cache_maximum_age(
    vault_world: VaultWorld,
) -> None:
    """Both versions stay redacted: a result written before the rotation may still carry one."""
    provider = vault_world.provider(cache_seconds=30)
    first = vault_world.values["fortigate/api-token"]
    assert (await provider.get("fortigate/api-token")).get_secret_value() == first
    rotated = fake("fortigate-token-v2")
    vault_world.vault.put("knots/fortigate", {"api-token": rotated})

    vault_world.clock.advance(29)
    cached = await provider.get("fortigate/api-token")
    assert cached.get_secret_value() == first
    vault_world.clock.advance(1)
    assert (await provider.get("fortigate/api-token")).get_secret_value() == rotated
    assert vault_world.vault.counters.reads == 2
    assert provider.redactor.redact_text(f"{first} {rotated}") == f"{REDACTED} {REDACTED}"


async def test_without_a_cache_every_lookup_reads(vault_world: VaultWorld) -> None:
    provider = vault_world.provider(cache_seconds=0)
    for _ in range(3):
        await provider.get("fortigate/api-token")
    assert vault_world.vault.counters.reads == 3


async def test_a_hanging_vault_times_out_as_unavailable(vault_world: VaultWorld) -> None:
    """Inside a connector call the runner counts this as transient: the queue retries."""
    vault_world.vault.fault = VaultFault.HANG
    provider = vault_world.provider(timeout=0.2)
    started = time.monotonic()
    with pytest.raises(SecretsProviderUnavailableError, match="login timed out") as info:
        await provider.get("fortigate/api-token")
    assert time.monotonic() - started < 2
    assert isinstance(info.value, ConnectorUnavailableError)
    assert isinstance(info.value, SecretNotFoundError)


@pytest.mark.parametrize(
    ("fault", "status"),
    [(VaultFault.SEALED, 503), (VaultFault.SERVER_ERROR, 500), (VaultFault.RATE_LIMIT, 429)],
)
async def test_an_unavailable_vault_is_unavailable(
    vault_world: VaultWorld, fault: VaultFault, status: int
) -> None:
    provider = vault_world.provider()
    vault_world.vault.fault = fault
    with pytest.raises(SecretsProviderUnavailableError, match=f"HTTP {status}"):
        await provider.get("fortigate/api-token")


async def test_a_cached_value_outlives_a_short_outage(vault_world: VaultWorld) -> None:
    provider = vault_world.provider(cache_seconds=60)
    await provider.get("fortigate/api-token")
    vault_world.vault.fault = VaultFault.SEALED
    vault_world.clock.advance(59)
    assert (await provider.get("fortigate/api-token")).get_secret_value()
    vault_world.clock.advance(1)
    with pytest.raises(SecretsProviderUnavailableError):
        await provider.get("fortigate/api-token")


@pytest.mark.parametrize(
    "reference", ["fortigate", "../sys/policy", "a/../b", "a//b", "a/b?x=1", "a/.b", "a/b/"]
)
async def test_an_invalid_reference_never_reaches_vault(
    vault_world: VaultWorld, reference: str
) -> None:
    with pytest.raises(SecretNotFoundError, match="not a valid Vault reference"):
        await vault_world.provider().get(reference)
    assert vault_world.vault.counters.logins == 0


def test_settings_are_validated(vault_world: VaultWorld) -> None:
    def build(**overrides: str) -> VaultKvSecretsProvider:
        values = {
            "addr": "https://vault.bank.example:8200",
            "mount": "secret",
            "path_prefix": "knots",
        }
        values.update(overrides)
        return VaultKvSecretsProvider(
            values["addr"],
            role_id_file=vault_world.role_id_file,
            secret_id_file=vault_world.secret_id_file,
            mount=values["mount"],
            path_prefix=values["path_prefix"],
        )

    assert "vault.bank.example" in repr(build())
    with pytest.raises(ValueError, match="NFR-09"):
        build(addr="http://vault.bank.example:8200")
    with pytest.raises(ValueError, match="credentials"):
        build(addr="https://user:pw@vault.bank.example")
    with pytest.raises(ValueError, match="mount"):
        build(mount="../sys")
    with pytest.raises(ValueError, match="path prefix"):
        build(path_prefix="knots/../x")
