"""Process-wide wiring of the signal intake, built lazily on the first poll.

Sources come from ``add_source_factory`` (a deployment's real connectors). With
``VIBESOAR_SIGNALS_SIMULATOR=live`` the worker also registers the eight simulated sources
(``vibesoar_connectors_mock.sources``), which publish a bank's daily rhythm in real time.
They authenticate like the products they simulate: each asks the dev secrets provider for
``<source id>/api-token`` on every read (``vs-sim dev-secrets`` writes the tokens). With
``VIBESOAR_DEMO_CONNECTORS=http`` the eight sources are read over HTTP from the
``mock-world`` service at ``VIBESOAR_MOCK_WORLD_URL`` instead (LV-010), with the same tokens,
built by the connector loader for ``VIBESOAR_CONNECTOR_SOURCE`` (``content``, the default:
the active versions of the database, CN-021; ``content-baseline``: the shipped baseline
definitions; ``notebooks`` and ``notebooks-baseline``: the reads of each source with a
Bronze intake notebook run in its kernel, sealed into Bronze first, NB-021, from the PROD
notebook versions or from ``VIBESOAR_NOTEBOOKS_BASELINE_DIR``; ``portal`` stays code).
The intake reads the sources directly (each with its own timeout and circuit breaker,
and every item validated on its own), apart from the action mocks. Tests call
``configure``.
"""

import asyncio
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_connector_sdk import Connector, ConnectorDescription
from vibesoar_connector_sdk.secrets import DEV_SECRETS_FILE
from vibesoar_connectors_mock.remote import DEFAULT_WORLD_URL
from vibesoar_connectors_mock.sources import SOURCE_PRODUCTS, SOURCES, build_sources
from vibesoar_contracts.enums import Classification
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_worker.connectors import (
    DEFAULT_BASELINE_DIR,
    SOURCE_ORDER,
    ConnectorLoader,
    ConnectorSource,
)
from vibesoar_worker.connectors.loader import DEFAULT_NOTEBOOKS_DIR, DEFAULT_SOURCE
from vibesoar_worker.detection.signals import SignalCorrelator
from vibesoar_worker.secrets_provider import connector_secrets
from vibesoar_worker.signals.intake import IntakeSettings, SignalIntake

SourceFactory = Callable[[], Connector]

FLOORS: dict[str, Classification] = {s.id: s.min_classification for s in SOURCES}
LABELS: dict[str, str] = {**SOURCE_PRODUCTS, "defender-endpoint": "Microsoft Defender for Endpoint"}


class RuntimeSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    database_url: SecretStr = SecretStr("postgresql://vibesoar@127.0.0.1:5432/vibesoar")
    signals_simulator: Literal["off", "live"] = "off"
    dev_secrets_file: Path = DEV_SECRETS_FILE
    demo_connectors: Literal["none", "mock", "http"] = "none"
    mock_world_url: str = DEFAULT_WORLD_URL
    connector_source: ConnectorSource = DEFAULT_SOURCE
    connector_baseline_dir: Path = DEFAULT_BASELINE_DIR
    notebooks_baseline_dir: Path = DEFAULT_NOTEBOOKS_DIR


_factories: list[SourceFactory] = []
_intake: SignalIntake | None = None
_lock = asyncio.Lock()


def add_source_factory(factory: SourceFactory) -> None:
    _factories.append(factory)


def configure(intake: SignalIntake | None) -> None:
    """Install a ready intake, or ``None`` to reset to lazy construction."""
    global _intake
    _intake = intake


async def build_default_intake(settings: RuntimeSettings | None = None) -> SignalIntake:
    settings = settings if settings is not None else RuntimeSettings()
    connectors: dict[str, Connector] = {}
    if settings.signals_simulator == "live":
        secrets = connector_secrets(settings.dev_secrets_file)
        if settings.demo_connectors == "http":
            loader = ConnectorLoader(
                secrets,
                source=settings.connector_source,
                base_url=settings.mock_world_url,
                baseline_dir=settings.connector_baseline_dir,
                notebooks_dir=settings.notebooks_baseline_dir,
            )
            for source_id, remote in zip(SOURCE_ORDER, loader.sources(), strict=True):
                connectors[source_id] = remote
        else:
            for source in build_sources(secrets=secrets).all():
                connectors[source.connector_id] = source
    for factory in _factories:
        connector = factory()
        description = ConnectorDescription.model_validate(await connector.describe())
        if description.id in connectors:
            msg = f"signal source {description.id} is already registered"
            raise ValueError(msg)
        connectors[description.id] = connector
    sessions = system_sessions(async_engine(settings.database_url.get_secret_value()))
    return SignalIntake(
        sessions,
        connectors,
        correlator=SignalCorrelator(sessions, labels=LABELS),
        settings=IntakeSettings(),
        floors=FLOORS,
    )


async def get_intake() -> SignalIntake:
    global _intake
    async with _lock:
        if _intake is None:
            _intake = await build_default_intake()
        return _intake
