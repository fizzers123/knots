"""Process-wide wiring of the flow runner, built lazily (tests call ``configure``)."""

import asyncio

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_worker.flows.runner import FlowRunner, RepositorySettings
from vibesoar_worker.flows.sandbox import SandboxSettings


class DatabaseSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    database_url: SecretStr = SecretStr("postgresql://vibesoar@127.0.0.1:5432/vibesoar")


def default_runner() -> FlowRunner:
    """A runner on the worker's database, the configured repository and sandbox limits.
    Build it on the event loop that will use it (the engine belongs to that loop)."""
    engine = async_engine(DatabaseSettings().database_url.get_secret_value())
    return FlowRunner(system_sessions(engine), RepositorySettings().open(), SandboxSettings())


_runner: FlowRunner | None = None
_lock = asyncio.Lock()


def configure(runner: FlowRunner | None) -> None:
    global _runner
    _runner = runner


async def get_runner() -> FlowRunner:
    global _runner
    async with _lock:
        if _runner is None:
            _runner = default_runner()
        return _runner
