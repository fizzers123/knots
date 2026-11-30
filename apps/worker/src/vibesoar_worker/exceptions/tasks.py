"""Procrastinate periodic task: remind and expire security exceptions every five minutes."""

from collections.abc import Callable
from datetime import UTC, datetime

import structlog
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_worker.app import app
from vibesoar_worker.exceptions.sweep import SweepReport, sweep
from vibesoar_worker.settings import Settings

log = structlog.get_logger("vibesoar.exceptions")

TASK_NAME = "vibesoar.exceptions.sweep"
QUEUE = "exceptions"
CRON = "*/5 * * * *"
PERIODIC_ID = "exceptions-sweep"


def utc_now() -> datetime:
    return datetime.now(UTC)


_sessions: async_sessionmaker[AsyncSession] | None = None
_clock: Callable[[], datetime] = utc_now


def configure(
    sessions: async_sessionmaker[AsyncSession] | None,
    clock: Callable[[], datetime] | None = None,
) -> None:
    """Install sessions (and a clock) for tests, or ``None`` to reset to the defaults."""
    global _sessions, _clock
    _sessions = sessions
    _clock = clock or utc_now


def _get_sessions() -> async_sessionmaker[AsyncSession]:
    global _sessions
    if _sessions is None:
        url = Settings().database_url.get_secret_value()
        _sessions = system_sessions(async_engine(url))
    return _sessions


async def run_sweep() -> SweepReport:
    """One sweep in its own transaction."""
    async with _get_sessions()() as session, session.begin():
        report = await sweep(session, _clock())
    if report.reminded or report.expired:
        log.info(
            "exceptions.sweep",
            reminded=len(report.reminded),
            expired=len(report.expired),
            reopened=len(report.reopened),
        )
    return report


@app.periodic(cron=CRON, periodic_id=PERIODIC_ID)
@app.task(name=TASK_NAME, queue=QUEUE, queueing_lock=TASK_NAME)
async def sweep_exceptions(timestamp: int) -> None:
    """``timestamp`` is the schedule slot, unused: the sweep looks at the current time."""
    del timestamp
    await run_sweep()
