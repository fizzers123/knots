"""External secrets providers behind ``SecretsProvider`` (FT-060, NFR-08).

- ``VaultKvSecretsProvider``: the Vault KV v2 HTTP API with AppRole (HashiCorp Vault,
  OpenBao);
- ``AzureKeyVaultSecretsProvider``: Azure Key Vault with Entra ID client credentials;
- ``SecretsProviderConfig`` and ``build_secrets_provider``: the choice by
  ``VIBESOAR_SECRETS_PROVIDER`` (default ``file``, the development file provider).

See ``packages/connector-sdk/README.md`` (Secrets) and ``docs/runbook.md`` (section 8.4).
"""

from vibesoar_connector_sdk.secret_stores.azure_key_vault import (
    AzureKeyVaultSecretsProvider,
    secret_name,
)
from vibesoar_connector_sdk.secret_stores.config import (
    SecretsProviderConfig,
    SecretsProviderKind,
    build_secrets_provider,
)
from vibesoar_connector_sdk.secret_stores.remote import (
    RemotePolicy,
    SecretAccessDeniedError,
    SecretsProviderUnavailableError,
)
from vibesoar_connector_sdk.secret_stores.vault import VaultKvSecretsProvider, split_reference

__all__ = [
    "AzureKeyVaultSecretsProvider",
    "RemotePolicy",
    "SecretAccessDeniedError",
    "SecretsProviderConfig",
    "SecretsProviderKind",
    "SecretsProviderUnavailableError",
    "VaultKvSecretsProvider",
    "build_secrets_provider",
    "secret_name",
    "split_reference",
]
