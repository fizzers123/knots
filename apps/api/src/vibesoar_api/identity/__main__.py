"""Run the identity reconciler: ``python -m vibesoar_api.identity`` (every 5 seconds)."""

import asyncio

from vibesoar_api.activity.resilience import configure_json_logs
from vibesoar_api.identity.reconciler import run_forever
from vibesoar_api.kernel.db import get_engine
from vibesoar_api.security import Service, enforce_startup


async def run() -> None:
    """Refuses to run in production with an unsafe database role (VS-040 review M4)."""
    await enforce_startup(Service.IDENTITY)
    await run_forever(get_engine())


def main() -> None:
    configure_json_logs()
    asyncio.run(run())


if __name__ == "__main__":
    main()
