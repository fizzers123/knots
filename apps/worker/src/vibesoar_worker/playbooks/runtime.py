"""Process-wide wiring of the playbook engine.

On import the package registers the built-in orchestration connector (approval gates,
child tasks) with the action engine's runtime, so the worker's ``ActionService`` offers
its actions. The ``PlaybookEngine`` is built lazily on the first job around that service,
with the sample library. Tests call ``configure`` instead.
"""

import asyncio

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import Connector, SecretsProvider
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_worker.actions import defer_execution
from vibesoar_worker.actions import runtime as actions_runtime
from vibesoar_worker.playbooks.builtin import DbChildTaskWriter, OrchestrationConnector
from vibesoar_worker.playbooks.engine import PlaybookEngine
from vibesoar_worker.playbooks.loader import PlaybookLibrary

_engine: PlaybookEngine | None = None
_lock = asyncio.Lock()
_installed = False


def _sessions() -> async_sessionmaker[AsyncSession]:
    url = actions_runtime.ActionsSettings().database_url.get_secret_value()
    return system_sessions(async_engine(url))


def orchestration_connector(_secrets: SecretsProvider) -> Connector:
    """Connector factory for the action runtime. Needs no credentials."""
    return OrchestrationConnector(DbChildTaskWriter(_sessions()))


def install() -> None:
    """Register the built-in connector once per process."""
    global _installed
    if not _installed:
        actions_runtime.add_connector_factory(orchestration_connector)
        _installed = True


def configure(engine: PlaybookEngine | None) -> None:
    global _engine
    _engine = engine


async def get_engine() -> PlaybookEngine:
    """The process's engine, built on first use. ``defer_advance`` is imported in the body:
    the tasks module imports this one."""
    global _engine
    async with _lock:
        if _engine is None:
            from vibesoar_worker.playbooks.tasks import defer_advance

            service = await actions_runtime.get_service(defer_execution)
            _engine = PlaybookEngine(
                service, _sessions(), PlaybookLibrary.builtin(), schedule=defer_advance
            )
        return _engine
