"""Process-wide wiring of the inventory sync, built lazily on the first job.

It shares the action engine's ``ConnectorRegistry`` (like enrichment), so the CMDB
connector has one circuit breaker per worker process and is registered once, through
``actions.runtime.add_connector_factory``. Tests call ``configure`` instead.
"""

import asyncio

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_worker.actions import runtime as actions_runtime
from vibesoar_worker.actions import tasks as actions_tasks
from vibesoar_worker.inventory.service import InventorySync


class InventorySettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    database_url: SecretStr = SecretStr("postgresql://vibesoar@127.0.0.1:5432/vibesoar")


_service: InventorySync | None = None
_lock = asyncio.Lock()


def configure(service: InventorySync | None) -> None:
    """Install a ready service, or ``None`` to reset to lazy construction."""
    global _service
    _service = service


async def build_default_service(settings: InventorySettings | None = None) -> InventorySync:
    settings = settings if settings is not None else InventorySettings()
    actions = await actions_runtime.get_service(actions_tasks.defer_execution)
    engine = async_engine(settings.database_url.get_secret_value())
    return InventorySync(system_sessions(engine), actions.registry)


async def get_service() -> InventorySync:
    global _service
    async with _lock:
        if _service is None:
            _service = await build_default_service()
        return _service
