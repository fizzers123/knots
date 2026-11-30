"""Secret store mocks for the external secrets providers (FT-060).

- ``FakeVault``: the Vault KV v2, AppRole and token API (HashiCorp Vault, OpenBao);
- ``FakeEntraTokenIssuer`` and ``FakeKeyVault``: Entra ID's client credentials grant and
  Azure Key Vault's secrets API;
- ``PrefixRouter``: mounts them side by side as one ASGI app;
- ``seed``: writes the development secrets into a store over its own API.

All of them are plain ASGI apps without a web framework; tests use
``httpx.ASGITransport``. See ``packages/connectors-mock/README.md`` (Secret stores).
"""

from vibesoar_connectors_mock.secret_stores.asgi import AsgiApp, PrefixRouter
from vibesoar_connectors_mock.secret_stores.key_vault import (
    VAULT_SCOPE,
    FakeEntraTokenIssuer,
    FakeKeyVault,
    KeyVaultFault,
)
from vibesoar_connectors_mock.secret_stores.vault import FakeVault, VaultFault, VaultPolicy

__all__ = [
    "VAULT_SCOPE",
    "AsgiApp",
    "FakeEntraTokenIssuer",
    "FakeKeyVault",
    "FakeVault",
    "KeyVaultFault",
    "PrefixRouter",
    "VaultFault",
    "VaultPolicy",
]
