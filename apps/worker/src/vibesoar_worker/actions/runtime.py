"""Process-wide wiring of the action engine.

The worker builds one ``ActionService`` lazily on the first job: the database from
``VIBESOAR_DATABASE_URL``, the dev secrets file from ``VIBESOAR_DEV_SECRETS_FILE`` and every
connector added with ``add_connector_factory`` (VS-017 registers the mocks this way).
Tests and other compositions call ``configure`` instead.
"""

import asyncio
from collections.abc import Callable
from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk import (
    Connector,
    ConnectorRegistry,
    SecretsProvider,
)
from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_worker.actions.service import ActionService, Defer
from vibesoar_worker.secrets_provider import connector_secrets

ConnectorFactory = Callable[[SecretsProvider], Connector]


class ActionsSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    database_url: SecretStr = SecretStr("postgresql://vibesoar@127.0.0.1:5432/vibesoar")
    dev_secrets_file: Path = DEV_SECRETS_FILE


_factories: list[ConnectorFactory] = []
_service: ActionService | None = None
_lock = asyncio.Lock()


def add_connector_factory(factory: ConnectorFactory) -> None:
    """Register a connector to be built (with the secrets provider) when the engine starts."""
    _factories.append(factory)


def configure(service: ActionService | None) -> None:
    """Install a ready service, or ``None`` to reset to lazy construction."""
    global _service
    _service = service


async def build_registry(settings: ActionsSettings | None = None) -> ConnectorRegistry:
    """A registry of every added connector, with the dev secrets provider. The engine
    builds one per process; a CLI (``vs-inventory sync``) builds its own."""
    settings = settings if settings is not None else ActionsSettings()
    secrets = connector_secrets(settings.dev_secrets_file)
    registry = ConnectorRegistry(redactor=secrets.redactor)
    for factory in _factories:
        await registry.register(factory(secrets))
    return registry


async def build_default_service(
    defer: Defer, settings: ActionsSettings | None = None
) -> ActionService:
    settings = settings if settings is not None else ActionsSettings()
    registry = await build_registry(settings)
    engine = async_engine(settings.database_url.get_secret_value())
    return ActionService(system_sessions(engine), registry, defer=defer)


async def get_service(defer: Defer) -> ActionService:
    global _service
    async with _lock:
        if _service is None:
            _service = await build_default_service(defer)
        return _service
