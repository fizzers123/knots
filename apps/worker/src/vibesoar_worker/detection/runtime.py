"""Process-wide wiring of detection, built lazily on the first poll.

Connectors come from ``add_connector_factory`` (like the action engine). With
``VIBESOAR_DETECTION_SIMULATOR=sec-inc-48213`` the worker instead loads the twelve mocks
and replays that scenario into them once at start, so ``make dev`` shows the demo incident
without real products. With ``VIBESOAR_DEMO_CONNECTORS=http`` the simulator is not used:
the mock world already holds the seeded scenario, and detection reads it over HTTP through
the factories of ``vibesoar_worker.demo`` (LV-010). Tests and other compositions call
``configure``.
"""

import asyncio
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk import (
    Connector,
    ConnectorRegistry,
    SecretsProvider,
)
from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
from vibesoar_connectors_mock import build_suite
from vibesoar_connectors_mock.scenario import SCENARIOS, SEEDED_ALERTS, ScenarioEngine
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_worker.connectors.budgets import current as current_budgets
from vibesoar_worker.detection.service import DetectionService
from vibesoar_worker.secrets_provider import connector_secrets

ConnectorFactory = Callable[[SecretsProvider], Connector]


class RuntimeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    database_url: SecretStr = SecretStr("postgresql://vibesoar@127.0.0.1:5432/vibesoar")
    dev_secrets_file: Path = DEV_SECRETS_FILE
    detection_simulator: str | None = Field(
        default=None, description="Scenario replayed into the mock connectors at start."
    )
    demo_connectors: Literal["none", "mock", "http"] = "none"

    @property
    def simulates(self) -> bool:
        """The in-process simulator runs, except against the mock world over HTTP."""
        return self.detection_simulator is not None and self.demo_connectors != "http"


_factories: list[ConnectorFactory] = []
_known_alerts: dict[str, str] = {}
_service: DetectionService | None = None
_lock = asyncio.Lock()


def add_connector_factory(factory: ConnectorFactory) -> None:
    _factories.append(factory)


def add_known_alerts(alerts: Mapping[str, str]) -> None:
    """Alerts already held by a ticket that detection did not create (the demo seed)."""
    _known_alerts.update(alerts)


def configure(service: DetectionService | None) -> None:
    """Install a ready service, or ``None`` to reset to lazy construction."""
    global _service
    _service = service


async def build_registry(settings: RuntimeSettings) -> ConnectorRegistry:
    secrets = connector_secrets(settings.dev_secrets_file)
    registry = ConnectorRegistry(redactor=secrets.redactor)
    if settings.simulates and settings.detection_simulator is not None:
        scenario = SCENARIOS.get(settings.detection_simulator)
        if scenario is None:
            msg = f"unknown scenario {settings.detection_simulator!r}"
            raise ValueError(msg)
        suite = build_suite()
        await ScenarioEngine(suite).replay(scenario)
        await suite.register(registry)
    for factory in _factories:
        await registry.register(factory(secrets))
    return registry


async def build_default_service(settings: RuntimeSettings | None = None) -> DetectionService:
    """The worker's detection service.

    The simulator replays the seeded scenario, so its alerts count as known: never a second
    incident for them. NB-094: the poll follows the process's rate budgets, the ones its
    reads draw from (the process runtime's sealing ports); a service built elsewhere has none.
    """
    settings = settings if settings is not None else RuntimeSettings()
    registry = await build_registry(settings)
    engine = async_engine(settings.database_url.get_secret_value())
    known = dict(_known_alerts)
    if settings.simulates:
        known.update(SEEDED_ALERTS)
    return DetectionService(
        system_sessions(engine), registry, known_alerts=known, budgets=current_budgets()
    )


async def get_service() -> DetectionService:
    global _service
    async with _lock:
        if _service is None:
            _service = await build_default_service()
        return _service
