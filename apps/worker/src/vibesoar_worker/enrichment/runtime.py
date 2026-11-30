"""Process-wide wiring of the enrichment pipeline.

The service is built lazily on the first job. It shares the action engine's
``ConnectorRegistry`` (``vibesoar_worker.actions.runtime``), so each connector has one
circuit breaker per worker process and is registered once, through
``actions.runtime.add_connector_factory``. Tests call ``configure`` instead.
"""

import asyncio
from datetime import timedelta

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_worker.actions import runtime as actions_runtime
from vibesoar_worker.actions import tasks as actions_tasks
from vibesoar_worker.enrichment.pipeline import (
    DEFAULT_BUDGET_SECONDS,
    DEFAULT_PIVOT_WAIT_SECONDS,
    EnrichmentService,
)


class EnrichmentSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_", env_file=".env", extra="ignore")

    database_url: SecretStr = SecretStr("postgresql://vibesoar@127.0.0.1:5432/vibesoar")
    enrichment_budget_seconds: float = Field(default=DEFAULT_BUDGET_SECONDS, gt=0, le=60)
    enrichment_pivot_wait_seconds: float = Field(default=DEFAULT_PIVOT_WAIT_SECONDS, ge=0, le=30)
    enrichment_max_age_days: int = Field(default=30, ge=1, le=365)
    enrichment_retry_degraded_seconds: int = Field(default=300, ge=10)
    enrichment_sweep_limit: int = Field(default=50, ge=1, le=1000)

    @property
    def max_age(self) -> timedelta:
        return timedelta(days=self.enrichment_max_age_days)

    @property
    def retry_degraded_after(self) -> timedelta:
        return timedelta(seconds=self.enrichment_retry_degraded_seconds)


_service: EnrichmentService | None = None
_settings: EnrichmentSettings | None = None
_lock = asyncio.Lock()


def configure(
    service: EnrichmentService | None, settings: EnrichmentSettings | None = None
) -> None:
    """Install a ready service (and settings), or ``None`` to reset to lazy construction."""
    global _service, _settings
    _service = service
    _settings = settings


def settings() -> EnrichmentSettings:
    global _settings
    if _settings is None:
        _settings = EnrichmentSettings()
    return _settings


async def build_default_service(config: EnrichmentSettings | None = None) -> EnrichmentService:
    """The enrichment service of this process. The promoted CMDB enrichment flow decides
    which hosts link the ticket (KN-014); the flows modules are imported late, because the
    flows package imports this one's pipeline."""
    config = config if config is not None else settings()
    actions = await actions_runtime.get_service(actions_tasks.defer_execution)
    engine = async_engine(config.database_url.get_secret_value())
    from vibesoar_worker.flows import runtime as flows_runtime
    from vibesoar_worker.flows.enrichment import FlowServiceLinker

    return EnrichmentService(
        system_sessions(engine),
        actions.registry,
        budget_seconds=config.enrichment_budget_seconds,
        pivot_wait_seconds=config.enrichment_pivot_wait_seconds,
        service_linker=FlowServiceLinker(await flows_runtime.get_runner()),
    )


async def get_service() -> EnrichmentService:
    global _service
    async with _lock:
        if _service is None:
            _service = await build_default_service()
        return _service
