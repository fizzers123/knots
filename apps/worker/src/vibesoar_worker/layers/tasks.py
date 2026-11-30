"""Procrastinate tasks of the layer backends: ``vibesoar.layers.ship`` (every minute) and
``vibesoar.layers.reconcile`` (hourly at minute 37, after the seal at minute 7). Both do
nothing while no external backend is loaded (``builtin`` only)."""

from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_db.engine import async_engine
from vibesoar_db.rls import system_sessions
from vibesoar_worker.app import app
from vibesoar_worker.layers.loader import BackendLoader
from vibesoar_worker.layers.shipping import reconcile_once, ship_once
from vibesoar_worker.settings import Settings

QUEUE = "layers"
SHIP_TASK = "vibesoar.layers.ship"
SHIP_LOCK = "layers-ship"
SHIP_CRON = "* * * * *"
RECONCILE_TASK = "vibesoar.layers.reconcile"
RECONCILE_LOCK = "layers-reconcile"
RECONCILE_CRON = "37 * * * *"

Sessions = async_sessionmaker[AsyncSession]

_sessions: Sessions | None = None
_loader: BackendLoader | None = None


def configure(sessions: Sessions | None, loader: BackendLoader | None = None) -> None:
    """Install sessions and a loader (tests), or ``None`` to reset to the defaults."""
    global _sessions, _loader
    _sessions = sessions
    _loader = loader


def sessions() -> Sessions:
    global _sessions
    if _sessions is None:
        _sessions = system_sessions(async_engine(Settings().database_url.get_secret_value()))
    return _sessions


def loader() -> BackendLoader:
    """This process's loader (one per worker process)."""
    global _loader
    if _loader is None:
        _loader = BackendLoader(sessions())
    return _loader


def readiness_warnings() -> list[str]:
    """For ``/readyz``: ``layers_backend_unavailable`` while the active backend is not
    loaded in this process."""
    return _loader.warnings() if _loader is not None else []


@app.periodic(cron=SHIP_CRON, periodic_id="layers-ship", queueing_lock=SHIP_LOCK)
@app.task(name=SHIP_TASK, queue=QUEUE, lock=SHIP_LOCK)
async def ship_layers(timestamp: int) -> None:
    """``timestamp`` is the schedule slot; the spool is always read now."""
    del timestamp
    state = await loader().refresh()
    await ship_once(sessions(), state, now=datetime.now(UTC))


@app.periodic(cron=RECONCILE_CRON, periodic_id="layers-reconcile", queueing_lock=RECONCILE_LOCK)
@app.task(name=RECONCILE_TASK, queue=QUEUE, lock=RECONCILE_LOCK)
async def reconcile_layers(timestamp: int) -> None:
    del timestamp
    state = await loader().refresh()
    await reconcile_once(sessions(), state, now=datetime.now(UTC))
