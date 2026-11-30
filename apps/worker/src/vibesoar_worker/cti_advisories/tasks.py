"""Procrastinate tasks of the CTI advisory step (AN-033, ``sync.py``), queue ``cti``:

- ``vibesoar.cti.advisories.now``: queued by the commit of a Silver run that wrote CTI
  report rows, once per instance (``trigger.py``, queueing lock ``cti-advisories:<instance>``);
- ``vibesoar.cti.advisories`` (every 15 minutes): every instance, the fallback when a
  trigger was lost.

Both hold the task lock ``cti-advisories``: runs never overlap. One transaction in system
scope per run. The advisory collections come from the ``connectors`` version in force
(the ``taxii-cti`` instance's ``instanceId`` and ``advisoryCollections``); without a loaded
version no collection is an advisory collection, and nothing is created (deny by default).
"""

from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.cti import CTI_CONNECTOR
from vibesoar_db.engine import async_engine
from vibesoar_db.rls import apply_system_scope, system_sessions
from vibesoar_worker.app import app
from vibesoar_worker.cti_advisories import plan, sync
from vibesoar_worker.cti_advisories.trigger import INSTANCE, NOW_TASK, TASK_LOCK
from vibesoar_worker.settings import Settings

TASK_NAME: Final = "vibesoar.cti.advisories"
QUEUE: Final = "cti"
CRON: Final = "*/15 * * * *"
PERIODIC_ID: Final = TASK_LOCK


def utc_now() -> datetime:
    return datetime.now(UTC)


def configured_collections() -> Mapping[str, frozenset[str]]:
    """The advisory collections of the ``connectors`` version in force (none without one)."""
    from vibesoar_worker.connectors.instances import connectors_in_force

    compiled = connectors_in_force()
    found = None if compiled is None else compiled.instance(CTI_CONNECTOR)
    if found is None or not found.enabled:
        return {}
    return plan.advisory_collections([found.attributes])


Loader = Callable[[AsyncSession], Awaitable[list[plan.Version]]]

_sessions: async_sessionmaker[AsyncSession] | None = None
_clock: Callable[[], datetime] = utc_now
_load: Loader = sync.load
_collections: sync.CollectionsOf = configured_collections


def configure(
    sessions: async_sessionmaker[AsyncSession] | None,
    clock: Callable[[], datetime] | None = None,
    load: Loader | None = None,
    collections: sync.CollectionsOf | None = None,
) -> None:
    """Install sessions (and a clock, the Silver reader and the advisory collections) for
    tests, or ``None`` to reset to the defaults."""
    global _sessions, _clock, _load, _collections
    _sessions = sessions
    _clock = clock or utc_now
    _load = load or sync.load
    _collections = collections or configured_collections


def _get_sessions() -> async_sessionmaker[AsyncSession]:
    global _sessions
    if _sessions is None:
        _sessions = system_sessions(async_engine(Settings().database_url.get_secret_value()))
    return _sessions


async def run(instance_id: str | None = None) -> sync.SyncReport:
    """One run, of every instance or of ``instance_id`` only."""
    collections = _collections()
    async with _get_sessions()() as session, session.begin():
        await apply_system_scope(session)
        versions = await _load(session)
        if instance_id is not None:
            versions = [v for v in versions if v.record.instance_id == instance_id]
        return await sync.apply(session, versions, collections, _clock())


@app.periodic(cron=CRON, periodic_id=PERIODIC_ID)
@app.task(name=TASK_NAME, queue=QUEUE, lock=PERIODIC_ID)
async def advisories(timestamp: int) -> None:
    """The scheduled run. ``timestamp`` is the schedule slot; a run always reads the
    current Silver rows."""
    del timestamp
    await run()


@app.task(name=NOW_TASK, queue=QUEUE, lock=PERIODIC_ID)
async def advisories_now(instance_id: str) -> None:
    """The run of one instance right after a Silver run (``trigger.py``). The queue is a
    boundary: what is not an instance id is refused."""
    if not INSTANCE.match(instance_id):
        msg = "instance_id is an instance slug"
        raise ValueError(msg)
    await run(instance_id)
