"""FT-060: the worker's connector secrets provider follows ``VIBESOAR_SECRETS_PROVIDER``."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from pydantic import ValidationError

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_connector_sdk.secret_stores import (
    AzureKeyVaultSecretsProvider,
    VaultKvSecretsProvider,
)
from vibesoar_worker import secrets_provider
from vibesoar_worker.actions import runtime as actions_runtime
from vibesoar_worker.secrets_provider import WorkerSecretsSettings, connector_secrets

VAULT = {
    "VIBESOAR_SECRETS_PROVIDER": "vault",
    "VIBESOAR_VAULT_ADDR": "https://vault.bank.example:8200",
    "VIBESOAR_VAULT_ROLE_ID_FILE": "/run/secrets/vault-role-id",
    "VIBESOAR_VAULT_SECRET_ID_FILE": "/run/secrets/vault-secret-id",
}


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    folder_without_the_checkouts_env_file = tmp_path
    monkeypatch.chdir(folder_without_the_checkouts_env_file)
    for name in (*VAULT, "VIBESOAR_SECRETS_CACHE_SECONDS"):
        monkeypatch.delenv(name, raising=False)
    secrets_provider.reset()
    yield
    secrets_provider.reset()


def test_the_default_is_a_fresh_dev_file_provider_as_before(tmp_path: Path) -> None:
    first = connector_secrets(tmp_path / "dev.json")
    second = connector_secrets(tmp_path / "dev.json")
    assert type(first) is DevFileSecretsProvider
    assert first is not second
    assert repr(first) == repr(DevFileSecretsProvider(tmp_path / "dev.json"))


async def test_the_action_engine_redacts_with_the_chosen_provider(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(actions_runtime, "_factories", [])
    for name, value in VAULT.items():
        monkeypatch.setenv(name, value)
    registry = await actions_runtime.build_registry(
        actions_runtime.ActionsSettings(dev_secrets_file=tmp_path / "dev.json")
    )
    assert registry.redactor is connector_secrets(tmp_path / "dev.json").redactor


def test_vault_from_the_environment_is_one_provider_per_process(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for name, value in VAULT.items():
        monkeypatch.setenv(name, value)
    first = connector_secrets(tmp_path / "dev.json")
    assert isinstance(first, VaultKvSecretsProvider)
    assert connector_secrets(tmp_path / "dev.json") is first
    monkeypatch.setenv("VIBESOAR_SECRETS_CACHE_SECONDS", "10")
    assert connector_secrets(tmp_path / "dev.json") is not first


def test_the_dotenv_file_is_read_like_every_worker_setting(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(
        "\n".join(
            [
                "VIBESOAR_SECRETS_PROVIDER=azure-key-vault",
                "VIBESOAR_AZURE_KEY_VAULT_URL=https://kv-knots.vault.example",
                "VIBESOAR_AZURE_TENANT_ID=00000000-0000-4000-8000-00000000c0de",
                "VIBESOAR_AZURE_CLIENT_ID=11111111-1111-4111-8111-11111111c0de",
                "VIBESOAR_AZURE_CLIENT_SECRET_FILE=/run/secrets/azure-client-secret",
            ]
        )
    )
    assert isinstance(connector_secrets(tmp_path / "dev.json"), AzureKeyVaultSecretsProvider)


def test_an_incomplete_choice_fails_at_start(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_SECRETS_PROVIDER", "vault")
    with pytest.raises(ValidationError, match="VIBESOAR_VAULT_ADDR"):
        WorkerSecretsSettings()
