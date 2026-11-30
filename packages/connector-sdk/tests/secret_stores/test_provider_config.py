"""FT-060: one setting chooses the provider; ``file`` stays the default and changes nothing."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.secret_stores import (
    AzureKeyVaultSecretsProvider,
    SecretsProviderConfig,
    SecretsProviderKind,
    VaultKvSecretsProvider,
    build_secrets_provider,
)

VAULT_ENV = {
    "VIBESOAR_SECRETS_PROVIDER": "vault",
    "VIBESOAR_VAULT_ADDR": "https://vault.bank.example:8200",
    "VIBESOAR_VAULT_ROLE_ID_FILE": "/run/secrets/vault-role-id",
    "VIBESOAR_VAULT_SECRET_ID_FILE": "/run/secrets/vault-secret-id",
}
AKV_ENV = {
    "VIBESOAR_SECRETS_PROVIDER": "azure-key-vault",
    "VIBESOAR_AZURE_KEY_VAULT_URL": "https://kv-knots.vault.example",
    "VIBESOAR_AZURE_TENANT_ID": "00000000-0000-4000-8000-00000000c0de",
    "VIBESOAR_AZURE_CLIENT_ID": "11111111-1111-4111-8111-11111111c0de",
    "VIBESOAR_AZURE_CLIENT_SECRET_FILE": "/run/secrets/azure-client-secret",
}


def test_the_default_is_todays_file_provider(tmp_path: Path) -> None:
    config = SecretsProviderConfig.from_env({"VIBESOAR_DEV_SECRETS_FILE": "ignored-here"})
    assert config.secrets_provider is SecretsProviderKind.FILE
    provider = build_secrets_provider(config, dev_secrets_file=tmp_path / "dev.json")
    assert type(provider) is DevFileSecretsProvider
    assert repr(provider) == repr(DevFileSecretsProvider(tmp_path / "dev.json"))


def test_an_empty_setting_is_unset() -> None:
    config = SecretsProviderConfig.from_env({"VIBESOAR_SECRETS_PROVIDER": ""})
    assert config.secrets_provider is SecretsProviderKind.FILE


def test_vault_is_built_from_its_settings(tmp_path: Path) -> None:
    config = SecretsProviderConfig.from_env(
        {**VAULT_ENV, "VIBESOAR_VAULT_KV_MOUNT": "kv", "VIBESOAR_SECRETS_CACHE_SECONDS": "15"}
    )
    provider = build_secrets_provider(config, dev_secrets_file=tmp_path / "dev.json")
    assert isinstance(provider, VaultKvSecretsProvider)
    assert "mount='kv'" in repr(provider)
    assert config.policy().cache_seconds == 15


def test_azure_key_vault_is_built_from_its_settings(tmp_path: Path) -> None:
    provider = build_secrets_provider(
        SecretsProviderConfig.from_env(AKV_ENV), dev_secrets_file=tmp_path / "dev.json"
    )
    assert isinstance(provider, AzureKeyVaultSecretsProvider)


@pytest.mark.parametrize(
    ("env", "missing"),
    [
        ({"VIBESOAR_SECRETS_PROVIDER": "vault"}, "VIBESOAR_VAULT_ADDR"),
        (
            {k: v for k, v in VAULT_ENV.items() if k != "VIBESOAR_VAULT_SECRET_ID_FILE"},
            "VIBESOAR_VAULT_SECRET_ID_FILE",
        ),
        (
            {k: v for k, v in AKV_ENV.items() if k != "VIBESOAR_AZURE_TENANT_ID"},
            "VIBESOAR_AZURE_TENANT_ID",
        ),
    ],
)
def test_a_chosen_provider_without_its_settings_fails_at_start(
    env: dict[str, str], missing: str
) -> None:
    with pytest.raises(ValidationError, match=missing):
        SecretsProviderConfig.from_env(env)


@pytest.mark.parametrize(
    "env",
    [
        {"VIBESOAR_SECRETS_PROVIDER": "hashicorp"},
        {"VIBESOAR_SECRETS_CACHE_SECONDS": "901"},
        {"VIBESOAR_SECRETS_CACHE_SECONDS": "-1"},
        {"VIBESOAR_SECRETS_TIMEOUT_SECONDS": "0"},
    ],
)
def test_an_invalid_setting_never_falls_back_to_the_file(env: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        SecretsProviderConfig.from_env(env)


def test_plain_http_only_to_the_named_service_hosts(tmp_path: Path) -> None:
    plain = {**VAULT_ENV, "VIBESOAR_VAULT_ADDR": "http://secret-store:8200"}
    with pytest.raises(ValueError, match="NFR-09"):
        build_secrets_provider(
            SecretsProviderConfig.from_env(plain), dev_secrets_file=tmp_path / "d.json"
        )
    allowed = SecretsProviderConfig.from_env(
        {**plain, "VIBESOAR_SECRETS_PLAIN_HTTP_HOSTS": "mock-world, secret-store"}
    )
    assert allowed.plain_http_hosts() == frozenset({"mock-world", "secret-store"})
    provider = build_secrets_provider(allowed, dev_secrets_file=tmp_path / "d.json")
    assert isinstance(provider, VaultKvSecretsProvider)
