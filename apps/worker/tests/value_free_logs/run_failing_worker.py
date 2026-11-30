"""A real procrastinate worker of KNOTS, with jobs that fail. Started as a subprocess by
``test_worker_logs.py`` (AN-080) against a scratch database (``VIBESOAR_DATABASE_URL``).

The process logs as the worker does (``vibesoar_db.logs.configure_process_logging``, then
``vibesoar_worker.__main__.install_process_handlers`` in the loop) and runs the worker's own
procrastinate app with two extra tasks:

- ``vibesoar.an080.fails`` inserts its argument twice into a unique column: the database
  error's DETAIL and the job's arguments both hold ``AN080_MARKER``;
- ``vibesoar.an080.loose`` leaves a failing task to the loop, its text the marker.

The worker stops once the queue is empty. The jobs' ids are logged by this script.
"""

import asyncio
import gc
import os

import structlog
from sqlalchemy import text

from vibesoar_db.engine import async_engine
from vibesoar_db.logs import configure_process_logging

MARKER = os.environ["AN080_MARKER"]
QUEUE = "an080"
TWICE = "INSERT INTO an080_marker (k) VALUES (:k)"


async def _fails_unwatched(value: str) -> None:
    raise ValueError(value)


def main() -> None:
    """The worker's modules are imported after the logs are set up, because they read
    their settings on import, as in ``python -m vibesoar_worker``."""
    configure_process_logging()
    from vibesoar_worker import __main__ as entry
    from vibesoar_worker.app import app

    log = structlog.get_logger("vibesoar.an080")

    @app.task(name="vibesoar.an080.fails", queue=QUEUE)
    async def fails(value: str) -> None:
        engine = async_engine()
        try:
            async with engine.begin() as connection:
                for _ in range(2):
                    await connection.execute(text(TWICE), {"k": value})
        finally:
            await engine.dispose()

    @app.task(name="vibesoar.an080.loose", queue=QUEUE)
    async def loose(value: str) -> None:
        task = asyncio.create_task(_fails_unwatched(value))
        await asyncio.sleep(0.05)
        del task
        gc.collect()

    async def run() -> None:
        entry.install_process_handlers()
        async with app.open_async():
            failing = await fails.defer_async(value=MARKER)
            unwatched = await loose.defer_async(value=MARKER)
            log.info("an080 jobs deferred", failing=failing, loose=unwatched)
            await app.run_worker_async(queues=[QUEUE], wait=False, install_signal_handlers=False)

    asyncio.run(run())


if __name__ == "__main__":
    main()
