"""Process-wide wiring of UEBA, built lazily on the first job.

The database comes from ``VIBESOAR_DATABASE_URL``, credentials from the dev secrets file
and the connectors from ``add_connector_factory`` (the same pattern as the action
engine). Tests and other compositions call ``configure`` instead.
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
from vibesoar_worker.secrets_provider import connector_secrets
from vibesoar_worker.ueba.service import UebaService

ConnectorFactory = Callable[[SecretsProvider], Connector]


class UebaSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    database_url: SecretStr = SecretStr("postgresql://vibesoar@127.0.0.1:5432/vibesoar")
    dev_secrets_file: Path = DEV_SECRETS_FILE


_factories: list[ConnectorFactory] = []
_service: UebaService | None = None
_lock = asyncio.Lock()


def add_connector_factory(factory: ConnectorFactory) -> None:
    _factories.append(factory)


def configure(service: UebaService | None) -> None:
    """Install a ready service, or ``None`` to reset to lazy construction."""
    global _service
    _service = service


async def build_default_service(settings: UebaSettings | None = None) -> UebaService:
    settings = settings if settings is not None else UebaSettings()
    secrets = connector_secrets(settings.dev_secrets_file)
    registry = ConnectorRegistry(redactor=secrets.redactor)
    for factory in _factories:
        await registry.register(factory(secrets))
    engine = async_engine(settings.database_url.get_secret_value())
    return UebaService(system_sessions(engine), registry)


async def get_service() -> UebaService:
    global _service
    async with _lock:
        if _service is None:
            _service = await build_default_service()
        return _service
