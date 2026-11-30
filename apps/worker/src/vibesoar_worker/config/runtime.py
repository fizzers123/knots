"""The worker's configuration runtime: its loader and the per-job snapshot middleware."""

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from typing import Self

import structlog
from procrastinate.job_context import JobContext
from procrastinate.worker import Worker
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from vibesoar_contracts.config import ConfigDomainId, ConfigProcessKind
from vibesoar_db.engine import async_engine
from vibesoar_policy.config.fence import ConfigDomainUnavailableError
from vibesoar_worker.config import scope
from vibesoar_worker.config.core.context import activate
from vibesoar_worker.config.core.loader import ConfigLoader
from vibesoar_worker.config.core.settings import ConfigRuntimeSettings
from vibesoar_worker.config.metrics import count_refusal
from vibesoar_worker.config.needs import needs_of

log = structlog.get_logger("vibesoar.config")


class ConfigUnavailableError(RuntimeError):
    """A configuration domain the job needs has nothing loadable (G16): the job is not run
    (or, when a fenced reader raised inside it, not finished). Retried by the queue
    (``retry``). ``domains``: the domains that refused it; ``reason``: always
    ``config_unavailable``."""

    def __init__(self, domains: tuple[ConfigDomainId, ...]) -> None:
        names = ",".join(d.value for d in domains) or ConfigDomainId.RBAC.value
        super().__init__(f"{scope.REASON}: {names}")
        self.domains = domains
        self.reason = scope.REASON


@dataclass(frozen=True)
class ConfigHealth:
    """What ``/readyz`` shows of the configuration (``vibesoar_worker.health``)."""

    blocked: bool
    """RBAC or an unscoped domain has nothing loadable: no job runs (503)."""
    degraded: tuple[str, ...] = ()
    """The scoped domains with nothing loadable (200 ``degraded``)."""
    unavailable: tuple[str, ...] = ()
    """Every domain with nothing loadable except RBAC (RBAC's own refusal is the status)."""


def _task_name(context: JobContext) -> str | None:
    """The job's task name; ``None`` for a context without a job (a test's bare context),
    which is then undeclared and needs every domain."""
    job = getattr(context, "job", None)
    name = getattr(job, "task_name", None)
    return name if isinstance(name, str) else None


class WorkerConfigRuntime:
    def __init__(self, loader: ConfigLoader, engine: AsyncEngine | None = None) -> None:
        self.loader = loader
        self._engine = engine

    @classmethod
    def from_database_url(
        cls, database_url: str, settings: ConfigRuntimeSettings | None = None
    ) -> Self:
        engine = async_engine(database_url)

        def sessions() -> AbstractAsyncContextManager[AsyncSession]:
            return AsyncSession(engine, expire_on_commit=False)

        loader = ConfigLoader(sessions=sessions, kind=ConfigProcessKind.WORKER, settings=settings)
        return cls(loader, engine)

    def ready(self) -> bool:
        """For the health server's ``/readyz`` (``HealthState.config``): ``False`` only while
        no job can run (RBAC or an unscoped domain has nothing loadable). A scoped domain
        that is down leaves the worker ready, degraded (:meth:`health`)."""
        return not scope.blocks_every_job(self.loader.snapshot(), self.loader.own_snapshot())

    def unavailable(self) -> tuple[ConfigDomainId, ...]:
        """Every domain with nothing loadable, RBAC included (the metrics' source)."""
        return scope.unavailable(self.loader.snapshot(), self.loader.own_snapshot())

    def health(self) -> ConfigHealth:
        snapshot = self.loader.snapshot()
        rbac = self.loader.own_snapshot()
        return ConfigHealth(
            blocked=scope.blocks_every_job(snapshot, rbac),
            degraded=tuple(d.value for d in scope.degraded(snapshot)),
            unavailable=tuple(
                d.value for d in scope.unavailable(snapshot, rbac) if d is not ConfigDomainId.RBAC
            ),
        )

    async def start(self) -> None:
        await self.loader.start()

    async def run(self, stop: asyncio.Event) -> None:
        try:
            await self.loader.run(stop)
        finally:
            if self._engine is not None:
                await self._engine.dispose()

    async def middleware(
        self, call_next: Callable[[], Awaitable[object]], context: JobContext, worker: Worker
    ) -> object:
        """Procrastinate ``worker_middleware``: one snapshot for the whole job.

        A job is refused when a domain it needs (``needs``; not declared: every domain),
        RBAC or an unscoped domain has nothing loadable. Otherwise it runs with the domains
        that are down fenced off: a reader of one raises, and the job is refused then."""
        snapshot = self.loader.snapshot()
        task_name = _task_name(context)
        refusing = scope.blocking(snapshot, self.loader.own_snapshot(), needs_of(task_name))
        if refusing:
            self._refuse(refusing, task_name, "before_run")
            raise ConfigUnavailableError(refusing)
        with activate(snapshot, fence=True):
            try:
                return await call_next()
            except ConfigDomainUnavailableError as error:
                refused = (error.domain,)
                self._refuse(refused, task_name, "fenced_read")
                raise ConfigUnavailableError(refused) from error

    @staticmethod
    def _refuse(domains: tuple[ConfigDomainId, ...], task_name: str | None, stage: str) -> None:
        count_refusal(domains, task_name)
        log.warning(
            "config.job_refused",
            reason=scope.REASON,
            domains=[d.value for d in domains],
            task=task_name,
            stage=stage,
        )
