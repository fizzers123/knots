"""Choosing the secrets provider with one setting (FT-060).

``VIBESOAR_SECRETS_PROVIDER=file|vault|azure-key-vault``, default ``file``: the development
file provider over ``VIBESOAR_DEV_SECRETS_FILE``, exactly as before. Nothing changes until
the setting is switched, and an unknown value or a missing setting of the chosen provider is
an error at start, never a silent fall back to the file.

The field names are the environment names without ``VIBESOAR_``, so a pydantic-settings
class (the worker's) can inherit this model, and ``from_env`` reads a plain mapping.
Settings hold file paths and URLs, never a secret value.
"""

from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from vibesoar_connector_sdk.secret_stores.azure_key_vault import (
    API_VERSION,
    DEFAULT_AUTHORITY,
    AzureKeyVaultSecretsProvider,
)
from vibesoar_connector_sdk.secret_stores.remote import (
    MAX_CACHE_SECONDS,
    AsyncTransport,
    Clock,
    RemotePolicy,
)
from vibesoar_connector_sdk.secret_stores.vault import VaultKvSecretsProvider
from vibesoar_connector_sdk.secrets import DevFileSecretsProvider, SecretRedactor, SecretsProvider

ENV_PREFIX = "VIBESOAR_"


class SecretsProviderKind(StrEnum):
    FILE = "file"
    VAULT = "vault"
    AZURE_KEY_VAULT = "azure-key-vault"


_REQUIRED: dict[SecretsProviderKind, tuple[str, ...]] = {
    SecretsProviderKind.FILE: (),
    SecretsProviderKind.VAULT: ("vault_addr", "vault_role_id_file", "vault_secret_id_file"),
    SecretsProviderKind.AZURE_KEY_VAULT: (
        "azure_key_vault_url",
        "azure_tenant_id",
        "azure_client_id",
        "azure_client_secret_file",
    ),
}


class SecretsProviderConfig(BaseModel):
    """Every ``VIBESOAR_*`` setting of the providers (``docs/runbook.md``, section 8.4)."""

    model_config = ConfigDict(extra="ignore", frozen=True)

    secrets_provider: SecretsProviderKind = SecretsProviderKind.FILE
    secrets_cache_seconds: float = Field(default=60.0, ge=0, le=MAX_CACHE_SECONDS)
    secrets_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    secrets_ca_file: Path | None = None
    secrets_plain_http_hosts: str = Field(default="mock-world", max_length=500)
    """Comma-separated compose service names reachable over plain ``http`` (demo only)."""

    vault_addr: str | None = Field(default=None, max_length=500)
    vault_kv_mount: str = Field(default="secret", max_length=200)
    vault_path_prefix: str = Field(default="knots", max_length=200)
    vault_namespace: str | None = Field(default=None, max_length=200)
    vault_approle_mount: str = Field(default="approle", max_length=200)
    vault_role_id_file: Path | None = None
    vault_secret_id_file: Path | None = None

    azure_key_vault_url: str | None = Field(default=None, max_length=500)
    azure_tenant_id: str | None = Field(default=None, max_length=254)
    azure_client_id: str | None = Field(default=None, max_length=254)
    azure_client_secret_file: Path | None = None
    azure_authority_url: str = Field(default=DEFAULT_AUTHORITY, max_length=500)
    azure_key_vault_api_version: str = Field(default=API_VERSION, max_length=20)

    @model_validator(mode="after")
    def _chosen_provider_is_complete(self) -> Self:
        missing = [
            f"{ENV_PREFIX}{name.upper()}"
            for name in _REQUIRED[self.secrets_provider]
            if getattr(self, name) in (None, "")
        ]
        if missing:
            msg = f"secrets provider {self.secrets_provider.value} needs {', '.join(missing)}"
            raise ValueError(msg)
        return self

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "SecretsProviderConfig":
        """The settings from ``VIBESOAR_*`` entries of ``env`` (empty entries are unset)."""
        values = {
            name: env[key]
            for name in cls.model_fields
            if (key := f"{ENV_PREFIX}{name.upper()}") in env and env[key] != ""
        }
        return cls.model_validate(values)

    def plain_http_hosts(self) -> frozenset[str]:
        return frozenset(h.strip() for h in self.secrets_plain_http_hosts.split(",") if h.strip())

    def policy(self) -> RemotePolicy:
        return RemotePolicy(
            timeout_seconds=self.secrets_timeout_seconds,
            connect_timeout_seconds=min(3.0, self.secrets_timeout_seconds),
            cache_seconds=self.secrets_cache_seconds,
            ca_file=self.secrets_ca_file,
        )


def build_secrets_provider(
    config: SecretsProviderConfig,
    *,
    dev_secrets_file: Path,
    redactor: SecretRedactor | None = None,
    transport: AsyncTransport | None = None,
    clock: Clock | None = None,
) -> SecretsProvider:
    """The provider ``config`` chooses. ``file`` is ``DevFileSecretsProvider(dev_secrets_file)``."""
    kind = config.secrets_provider
    if kind is SecretsProviderKind.FILE:
        return DevFileSecretsProvider(dev_secrets_file, redactor=redactor)
    if kind is SecretsProviderKind.VAULT:
        assert config.vault_addr is not None  # noqa: S101 - the validator guarantees it
        assert config.vault_role_id_file is not None  # noqa: S101 - the validator guarantees it
        assert config.vault_secret_id_file is not None  # noqa: S101 - the validator guarantees it
        return VaultKvSecretsProvider(
            config.vault_addr,
            role_id_file=config.vault_role_id_file,
            secret_id_file=config.vault_secret_id_file,
            mount=config.vault_kv_mount,
            path_prefix=config.vault_path_prefix,
            approle_mount=config.vault_approle_mount,
            namespace=config.vault_namespace,
            policy=config.policy(),
            plain_http_hosts=config.plain_http_hosts(),
            redactor=redactor,
            transport=transport,
            clock=clock,
        )
    assert config.azure_key_vault_url is not None  # noqa: S101 - the validator guarantees it
    assert config.azure_tenant_id is not None  # noqa: S101 - the validator guarantees it
    assert config.azure_client_id is not None  # noqa: S101 - the validator guarantees it
    assert config.azure_client_secret_file is not None  # noqa: S101 - the validator guarantees it
    return AzureKeyVaultSecretsProvider(
        config.azure_key_vault_url,
        tenant_id=config.azure_tenant_id,
        client_id=config.azure_client_id,
        client_secret_file=config.azure_client_secret_file,
        authority_url=config.azure_authority_url,
        api_version=config.azure_key_vault_api_version,
        policy=config.policy(),
        plain_http_hosts=config.plain_http_hosts(),
        redactor=redactor,
        transport=transport,
        clock=clock,
    )


__all__ = [
    "ENV_PREFIX",
    "SecretsProviderConfig",
    "SecretsProviderKind",
    "build_secrets_provider",
]
