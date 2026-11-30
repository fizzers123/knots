"""Procrastinate periodic tasks: ``vibesoar.insider.retention`` daily at 02:37 (ADR 0029 IR6)
and ``vibesoar.insider.reveals`` every five minutes (the end of reveals, IR5). Each runs in
its own transaction with a queueing lock, so runs never pile up."""

from collections.abc import Callable
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_policy.config.insider.active import active_insider
from vibesoar_worker.app import app
from vibesoar_worker.insider.retention import RetentionReport, end_reveals, sweep, utc_now
from vibesoar_worker.settings import Settings

RETENTION_TASK = "vibesoar.insider.retention"
RETENTION_CRON = "37 2 * * *"
REVEALS_TASK = "vibesoar.insider.reveals"
REVEALS_CRON = "*/5 * * * *"
QUEUE = "insider"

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
        _sessions = system_sessions(async_engine(Settings().database_url.get_secret_value()))
    return _sessions


async def run_retention() -> RetentionReport:
    """One sweep with the ``insider`` version this job was given (``None``: it waits)."""
    async with _get_sessions()() as session, session.begin():
        return await sweep(session, _clock(), active_insider())


async def run_reveals() -> list[str]:
    async with _get_sessions()() as session, session.begin():
        return await end_reveals(session, _clock())


@app.periodic(cron=RETENTION_CRON, periodic_id="insider-retention")
@app.task(name=RETENTION_TASK, queue=QUEUE, queueing_lock=RETENTION_TASK)
async def insider_retention(timestamp: int) -> None:
    """``timestamp`` is the schedule slot, unused: the sweep looks at the current time."""
    del timestamp
    await run_retention()


@app.periodic(cron=REVEALS_CRON, periodic_id="insider-reveals")
@app.task(name=REVEALS_TASK, queue=QUEUE, queueing_lock=REVEALS_TASK)
async def insider_reveals(timestamp: int) -> None:
    del timestamp
    await run_reveals()
