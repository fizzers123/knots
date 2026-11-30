"""Run the outbox-to-activity consumer: ``python -m vibesoar_api.activity``.

``VIBESOAR_ACTIVITY_METRICS_PORT`` (optional) serves the Prometheus metrics on that port,
on ``VIBESOAR_ACTIVITY_METRICS_HOST`` (default ``127.0.0.1``).
"""

import asyncio

from prometheus_client import start_http_server
from pydantic_settings import BaseSettings, SettingsConfigDict

from vibesoar_api.activity.consumer import run_forever
from vibesoar_api.activity.resilience import configure_json_logs
from vibesoar_api.kernel.db import get_engine
from vibesoar_api.security import Service, enforce_startup


class ConsumerSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESOAR_ACTIVITY_", extra="ignore")

    metrics_port: int | None = None
    metrics_host: str = "127.0.0.1"
    interval_seconds: float = 1.0


async def run() -> None:
    """Refuses to run in production with an unsafe database role (VS-040 review M4)."""
    await enforce_startup(Service.ACTIVITY)
    settings = ConsumerSettings()
    if settings.metrics_port is not None:
        start_http_server(settings.metrics_port, addr=settings.metrics_host)
    await run_forever(get_engine(), interval_seconds=settings.interval_seconds)


def main() -> None:
    configure_json_logs()
    asyncio.run(run())


if __name__ == "__main__":
    main()
