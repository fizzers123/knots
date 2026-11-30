"""Process-wide wiring of canaries, built lazily on the first task (tests call
``configure``).

The injector follows ``VIBESOAR_DEMO_CONNECTORS``:

- ``http`` (LV-010, the mock world over HTTP): a :class:`WorldInjector` around the mock
  world's admin client. Tests register one with :func:`set_world_client`; otherwise the
  first build creates :class:`vibesoar_worker.canary.world.AdminWorldClient` from
  ``VIBESOAR_MOCK_WORLD_URL`` and the admin token's own file
  ``VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE`` (LV-020, LR-6; never the connectors' dev
  secrets file). Without the admin token the runs end ``error`` ("no mock-world admin
  token"), never ``failed``, so nothing is degraded;
- anything else: the in-process :class:`SourceInjector` over the sources of this worker's
  signal intake (``signals.runtime``), which reads the simulator when
  ``VIBESOAR_SIGNALS_SIMULATOR=live``.
"""

import asyncio
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk import Connector, DevFileSecretsProvider, SecretNotFoundError
from vibesoar_connectors_mock.remote import DEFAULT_WORLD_URL
from vibesoar_connectors_mock.remote.wire import ADMIN_SECRETS_FILE, ADMIN_TOKEN_REF
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_worker.canary.connectors import ConnectorCanaries
from vibesoar_worker.canary.health import SourceHealth
from vibesoar_worker.canary.injector import (
    CanaryInjector,
    SourceInjector,
    UnavailableInjector,
    WorldClient,
    WorldInjector,
)
from vibesoar_worker.canary.notebooks import NotebookCanaries
from vibesoar_worker.canary.runner import CanaryRunner, CanarySettings
from vibesoar_worker.canary.service import CanaryService
from vibesoar_worker.canary.world import AdminWorldClient
from vibesoar_worker.flows.normaliser import runtime as flow_runtime
from vibesoar_worker.signals import runtime as signals_runtime


class RuntimeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    database_url: SecretStr = SecretStr("postgresql://vibesoar@127.0.0.1:5432/vibesoar")
    demo_connectors: str = "none"
    """``http``: the mock world (LV-010); anything else: the in-process sources."""
    mock_world_url: str = DEFAULT_WORLD_URL
    mock_world_admin_secrets_file: Path = ADMIN_SECRETS_FILE
    """``VIBESOAR_MOCK_WORLD_ADMIN_SECRETS_FILE``: the admin token, in a file of its own."""


_service: CanaryService | None = None
_world: WorldClient | None = None
_lock = asyncio.Lock()


def configure(service: CanaryService | None) -> None:
    global _service
    _service = service


def set_world_client(client: WorldClient | None) -> None:
    """Register the mock world's admin client (LV-010) for ``VIBESOAR_DEMO_CONNECTORS=http``."""
    global _world, _service
    _world = client
    _service = None


async def _intake_sources() -> Mapping[str, Connector]:
    return (await signals_runtime.get_intake()).connectors


async def _admin_client(settings: RuntimeSettings) -> WorldClient | None:
    """The admin client from the settings, or ``None`` without an admin token."""
    secrets = DevFileSecretsProvider(settings.mock_world_admin_secrets_file)
    try:
        await secrets.get(ADMIN_TOKEN_REF)
    except (SecretNotFoundError, ValueError, OSError):
        return None
    return AdminWorldClient.connect(settings.mock_world_url, secrets)


async def build_injector(settings: RuntimeSettings) -> CanaryInjector:
    global _world
    if settings.demo_connectors == "http":
        if _world is None:
            _world = await _admin_client(settings)
        if _world is None:
            return UnavailableInjector("no mock-world admin token")
        return WorldInjector(_world)
    return SourceInjector(await _intake_sources())


async def build_default_service(settings: RuntimeSettings | None = None) -> CanaryService:
    """The service with its rounds.

    - LR-4: a failure counts only while this worker's intake reads the source fine.
    - CN-024: the rounds after a connector switch, on the instances of the resolver (K9).
    - NB-024: the rounds after a Bronze notebook switch, through this worker's kernel host;
      NB-037c: after an Act notebook switch, through the Act version its runtime runs.
    """
    settings = settings if settings is not None else RuntimeSettings()
    sessions = system_sessions(async_engine(settings.database_url.get_secret_value()))
    canary_settings = CanarySettings()
    health = SourceHealth(
        await signals_runtime.get_intake(),
        lag_alarm_seconds=canary_settings.intake_lag_alarm_seconds,
    )
    runner = CanaryRunner(
        sessions, await build_injector(settings), settings=canary_settings, health=health
    )
    service = CanaryService(sessions, runner, forget_active_versions=flow_runtime().forget)
    service.connectors = ConnectorCanaries.from_settings(
        sessions,
        flows=service.start_source_flows,
        lookback=timedelta(minutes=canary_settings.connector_lookback_minutes),
    )
    service.notebooks = NotebookCanaries(
        sessions,
        flows=service.start_source_flows,
        lookback=timedelta(minutes=canary_settings.connector_lookback_minutes),
    )
    return service


async def get_service() -> CanaryService:
    global _service
    async with _lock:
        if _service is None:
            _service = await build_default_service()
        return _service
