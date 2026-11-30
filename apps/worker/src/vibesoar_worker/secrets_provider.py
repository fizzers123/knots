"""The worker's connector secrets provider, chosen by ``VIBESOAR_SECRETS_PROVIDER`` (FT-060).

Every place in the worker that builds the secrets provider for connectors (the action
engine, detection, UEBA, signal intake, the content runtime, the canaries) calls
:func:`connector_secrets` with its ``VIBESOAR_DEV_SECRETS_FILE``.

- ``file`` (the default): a new ``DevFileSecretsProvider`` over that file on each call,
  exactly what each of them built before.
- ``vault`` or ``azure-key-vault``: one provider per process and configuration, so the
  worker logs in once, shares its token and its cache, and one redactor knows every value
  handed out. A configuration error fails at start (``ValidationError`` names the missing
  setting), never falls back to the file.

The mock world's own credentials (its admin token and the scenario token, LR-6) are not
connector secrets and stay on their files.
"""

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk import DevFileSecretsProvider, SecretsProvider
from vibesoar_connector_sdk.secret_stores import (
    SecretsProviderConfig,
    SecretsProviderKind,
    build_secrets_provider,
)


class WorkerSecretsSettings(BaseSettings, SecretsProviderConfig):
    model_config = SettingsConfigDict(
        env_prefix="VIBESOAR_", env_file=".env", extra="ignore", frozen=True
    )


_shared: dict[str, SecretsProvider] = {}


def connector_secrets(
    dev_secrets_file: Path, settings: SecretsProviderConfig | None = None
) -> SecretsProvider:
    """The connectors' secrets provider of this process (see the module docstring)."""
    config = settings if settings is not None else WorkerSecretsSettings()
    if config.secrets_provider is SecretsProviderKind.FILE:
        return DevFileSecretsProvider(dev_secrets_file)
    key = SecretsProviderConfig.model_validate(config.model_dump()).model_dump_json()
    provider = _shared.get(key)
    if provider is None:
        provider = build_secrets_provider(config, dev_secrets_file=dev_secrets_file)
        _shared[key] = provider
    return provider


def reset() -> None:
    """Forget the shared providers (tests)."""
    _shared.clear()


__all__ = ["WorkerSecretsSettings", "connector_secrets", "reset"]
