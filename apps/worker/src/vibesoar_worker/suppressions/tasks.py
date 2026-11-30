"""Procrastinate periodic task: the suppressions sweep and the detection shadow, every minute.

The job runs under the worker's configuration snapshot (``WorkerConfigRuntime.middleware``),
so ``guardrails_in_force()`` is the loaded ``detection`` version's. The sweep and the shadow
run in separate transactions: a shadow failure never holds back an expiry.
"""

from collections.abc import Callable
from datetime import UTC, datetime

import structlog
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_db.engine import async_engine
from vibesoar_db.rls import apply_system_scope, system_sessions
from vibesoar_policy.config.detection.active import guardrails_in_force
from vibesoar_worker.app import app
from vibesoar_worker.config.core.settings import ConfigRuntimeSettings
from vibesoar_worker.settings import Settings
from vibesoar_worker.suppressions import shadow
from vibesoar_worker.suppressions.sweep import SweepReport, sweep

log = structlog.get_logger("vibesoar.suppressions")

TASK_NAME = "vibesoar.suppressions.sweep"
QUEUE = "suppressions"
CRON = "* * * * *"
PERIODIC_ID = "suppressions-sweep"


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
    """One sweep in its own transaction, then one shadow batch in another."""
    now = _clock()
    async with _get_sessions()() as session, session.begin():
        report = await sweep(session, now, guardrails_in_force())
    settings = ConfigRuntimeSettings()
    async with _get_sessions()() as session, session.begin():
        await apply_system_scope(session)
        counts = await shadow.evaluate(
            session,
            now,
            min_hours=settings.config_shadow_min_hours,
            min_decisions=settings.config_shadow_min_decisions,
        )
    changed = (
        report.lapsed
        or report.renewals_lapsed
        or report.expired
        or report.reminded
        or report.suspended
        or report.noted
        or report.reviewed
    )
    if changed or counts.decisions:
        log.info(
            "suppressions.sweep",
            lapsed=len(report.lapsed) + len(report.renewals_lapsed),
            expired=len(report.expired),
            reminded=len(report.reminded),
            suspended=len(report.suspended),
            noted=len(report.noted),
            reviewed=len(report.reviewed),
            shadow=counts.decisions,
        )
    return report


@app.periodic(cron=CRON, periodic_id=PERIODIC_ID)
@app.task(name=TASK_NAME, queue=QUEUE, queueing_lock=TASK_NAME)
async def sweep_suppressions(timestamp: int) -> None:
    """``timestamp`` is the schedule slot, unused: the sweep looks at the current time."""
    del timestamp
    await run_sweep()
