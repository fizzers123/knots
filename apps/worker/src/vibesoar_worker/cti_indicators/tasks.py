"""Procrastinate tasks of the CTI indicator sync (AN-032, ``sync.py``), queue ``cti``:

- ``vibesoar.cti.indicators.now``: queued by the commit of a Silver run that wrote CTI
  indicator rows, once per instance (``trigger.py``, queueing lock
  ``cti-indicators:<instance>``): a revocation stops matching as soon as Silver holds it;
- ``vibesoar.cti.indicators`` (every 5 minutes): every instance, the fallback when a
  trigger was lost.

Both hold the task lock ``cti-indicators``: runs never overlap. One transaction in system
scope per run. The instance in force is the enabled ``taxii-cti`` instance of the
``connectors`` version in force (AN-038); every other instance of the Silver rows is
switched off (``sync.apply``'s ``live``), none at all without a version."""

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.silver import CtiIndicatorRecord
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import apply_system_scope, system_sessions
from vibesoar_policy.config.connectors.compiled import CompiledConnectors
from vibesoar_worker.app import app
from vibesoar_worker.cti_indicators import silver_parameters, sync
from vibesoar_worker.cti_indicators.silver_parameters import configured_instance_id
from vibesoar_worker.cti_indicators.trigger import INSTANCE, NOW_TASK, TASK_LOCK
from vibesoar_worker.settings import Settings

TASK_NAME: Final = "vibesoar.cti.indicators"
QUEUE: Final = "cti"
CRON: Final = "*/5 * * * *"
PERIODIC_ID: Final = TASK_LOCK


def utc_now() -> datetime:
    return datetime.now(UTC)


_sessions: async_sessionmaker[AsyncSession] | None = None
_clock: Callable[[], datetime] = utc_now
Loader = Callable[[AsyncSession], Awaitable[list[CtiIndicatorRecord]]]
_load: Loader = sync.load
InForce = Callable[[], CompiledConnectors | None]
_in_force: InForce = silver_parameters.in_force


def configure(
    sessions: async_sessionmaker[AsyncSession] | None,
    clock: Callable[[], datetime] | None = None,
    load: Loader | None = None,
    in_force: InForce | None = None,
) -> None:
    """Install sessions (and a clock, the Silver reader and the ``connectors`` version in
    force) for tests, or ``None`` to reset to the defaults."""
    global _sessions, _clock, _load, _in_force
    _sessions = sessions
    _clock = clock or utc_now
    _load = load or sync.load
    _in_force = in_force or silver_parameters.in_force


def _get_sessions() -> async_sessionmaker[AsyncSession]:
    global _sessions
    if _sessions is None:
        _sessions = system_sessions(async_engine(Settings().database_url.get_secret_value()))
    return _sessions


async def run(instance_id: str | None = None) -> sync.SyncReport:
    """One sync, of every instance or of ``instance_id`` only."""
    async with _get_sessions()() as session, session.begin():
        await apply_system_scope(session)
        records = await _load(session)
        if instance_id is not None:
            records = [r for r in records if r.instance_id == instance_id]
        configured = configured_instance_id(_in_force())
        live = frozenset() if configured is None else frozenset({configured})
        return await sync.apply(session, records, _clock(), live=live)


@app.periodic(cron=CRON, periodic_id=PERIODIC_ID)
@app.task(name=TASK_NAME, queue=QUEUE, lock=PERIODIC_ID)
async def indicators(timestamp: int) -> None:
    """The scheduled sync. ``timestamp`` is the schedule slot; a run always reads the
    current Silver rows."""
    del timestamp
    await run()


@app.task(name=NOW_TASK, queue=QUEUE, lock=PERIODIC_ID)
async def indicators_now(instance_id: str) -> None:
    """The sync of one instance right after a Silver run (``trigger.py``). The queue is a
    boundary: what is not an instance id is refused."""
    if not INSTANCE.match(instance_id):
        msg = "instance_id is an instance slug"
        raise ValueError(msg)
    await run(instance_id)
