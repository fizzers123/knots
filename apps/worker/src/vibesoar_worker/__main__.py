"""Worker entry point. Run with ``python -m vibesoar_worker``.

The health server starts first. The worker then waits until the database and the
Procrastinate schema exist (created by ``vs-db migrate``), loads the active RBAC version
(``vibesoar_worker.config``, CF-021), starts the loop of the active connector versions
(``vibesoar_worker.connectors.activation``, CN-021) and of the active external layer backend
(``vibesoar_worker.layers``, LY-022), and runs the queue, every job under one snapshot: the
main loop on every queue and the action runs in a loop of their own, so an analyst's run
never waits behind periodic work (``vibesoar_worker.actions.loop``, AN-101).
A job is refused only when a configuration domain it needs is down (AN-049), and a refused
job is retried (``vibesoar_worker.config.retry``).

The logs are set up before anything else is imported (AN-080, ``vibesoar_db.logs``):
importing the worker's modules reads its settings, and a malformed database URL stops the
start there, logged by class and reason code. The event loop's errors and the startup
reasons are installed when the loop runs (:func:`install_process_handlers`).
"""

if __name__ == "__main__":
    from vibesoar_db.logs import configure_process_logging

    configure_process_logging()

import asyncio
from collections.abc import Mapping

import psycopg
import structlog

from vibesoar_db import logs
from vibesoar_db.dbrole import Service
from vibesoar_db.rolecheck import enforce_startup
from vibesoar_worker.actions.loop import run_worker_loops
from vibesoar_worker.app import app
from vibesoar_worker.config import WorkerConfigRuntime
from vibesoar_worker.config import retry as config_retry
from vibesoar_worker.config.core.content import ContentUnavailableError
from vibesoar_worker.config.metrics import COLLECTOR as CONFIG_METRICS
from vibesoar_worker.config.runtime import ConfigUnavailableError
from vibesoar_worker.connectors import instances as connector_instances
from vibesoar_worker.connectors.activation import start_for_process
from vibesoar_worker.cti_indicators import silver_parameters as cti_silver
from vibesoar_worker.health import HealthState, serve_health
from vibesoar_worker.layers import loader as layers_loader
from vibesoar_worker.layers import readiness_warnings as layers_warnings
from vibesoar_worker.settings import Settings

log = structlog.get_logger()

REASONS: Mapping[type[BaseException], str] = {
    ConfigUnavailableError: logs.StartupReason.CONFIG_UNAVAILABLE.value,
    ContentUnavailableError: logs.StartupReason.CONFIG_UNAVAILABLE.value,
}
"""The worker's own classes that name why a start or a job failed (AN-080)."""


def install_process_handlers() -> None:
    """In the running loop: its value-free error handler and the reason codes (AN-080)."""
    logs.install_loop_handler(asyncio.get_running_loop())
    logs.register_reasons(REASONS)


async def wait_for_schema(retry_seconds: float) -> None:
    while True:
        try:
            if await app.check_connection_async():
                return
            log.warning("queue schema missing, run `uv run vs-db migrate`")
        except psycopg.OperationalError as error:
            log.warning(
                "database not reachable, retrying",
                retry_seconds=retry_seconds,
                **logs.error_fields(error),
            )
        await asyncio.sleep(retry_seconds)


def install_snapshots_outside_jobs(config: WorkerConfigRuntime) -> None:
    """Hand the loaded configuration to the code that runs outside a job.

    Where each connector runs is the loaded ``connectors`` version: the activation loop
    builds its brokers on it (FT-061). The bank's TLP mapping for Silver is the loaded
    ``detection`` version (AN-062).
    """
    connector_instances.install(
        lambda: connector_instances.loaded_connectors(config.loader.snapshot())
    )
    cti_silver.install_detection(lambda: cti_silver.loaded_detection(config.loader.snapshot()))


async def run() -> None:
    """Start the worker, in this order.

    It refuses to run in production with an unsafe database role (VS-040 review M4). It
    loads the RBAC version it decides with, verified in this process (CF-021). A job
    refused for a configuration domain that is down is retried (AN-049). The active
    connector versions are polled every 5 s from boot on (CN-021), and so is the active
    external layer backend of this process (LY-022).
    """
    install_process_handlers()
    settings = Settings()
    state = HealthState()
    server = await serve_health(state, settings.worker_health_host, settings.worker_health_port)
    async with server, app.open_async():
        await wait_for_schema(settings.worker_retry_seconds)
        await enforce_startup(Service.WORKER)
        config = WorkerConfigRuntime.from_database_url(settings.database_url.get_secret_value())
        await config.start()
        state.config = config.ready
        state.config_health = config.health
        CONFIG_METRICS.add(config.unavailable)
        config_retry.install(app)
        install_snapshots_outside_jobs(config)
        activation = await start_for_process()
        state.extra_warnings = layers_warnings
        backends = layers_loader()
        await backends.refresh(force=True)
        state.ready = True
        log.info("worker started")
        stop = asyncio.Event()
        loader = asyncio.create_task(config.run(stop), name="config-runtime")
        layers = asyncio.create_task(backends.run(stop), name="layers-backend-loader")
        try:
            await run_worker_loops(app, worker_middleware=[config.middleware])
        finally:
            stop.set()
            await loader
            await layers
            if activation is not None:
                await activation.aclose()


def main() -> None:
    asyncio.run(run())


if __name__ == "__main__":
    main()
