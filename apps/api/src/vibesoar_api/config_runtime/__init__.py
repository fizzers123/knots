"""Loading the active RBAC version in the API, per-request snapshots and shadow evaluation
(CF-021, ADR 0017). See ``README.md``.

``setup(app)`` (found by discovery) adds the snapshot middleware and runs the loader with
the app's lifespan: the first request waits for the first load, then the loader polls
``config_activations`` at most every 5 s, flushes the shadow counts every minute and runs
the integrity sweep every hour.

The loader reads the database the requests read: ``kernel.db``'s engine, or the
``get_session`` a test app overrides (resolved at the first request, since a harness sets
its overrides after starting the app). A test app that overrides other dependencies but
not ``get_session`` has no database of its own, so no loader runs there and its requests
decide with the code's rules (``policyVersion`` ``code``); a production app never has
dependency overrides.
"""

import inspect
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager

from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config_runtime.core.context import (
    activate,
    current_snapshot,
    shadow_decide,
)
from vibesoar_api.config_runtime.core.in_flight import (
    deciding,
    policy_of,
    stricter_policy,
    stricter_requirement,
    submission_label,
)
from vibesoar_api.config_runtime.core.loader import ConfigLoader, Sessions
from vibesoar_api.config_runtime.core.settings import ConfigRuntimeSettings
from vibesoar_api.config_runtime.core.state import Snapshot
from vibesoar_api.config_runtime.middleware import (
    ConfigRuntime,
    LoaderFactory,
    PolicySnapshotMiddleware,
)
from vibesoar_api.kernel.db import get_engine, get_session
from vibesoar_contracts.config import ConfigProcessKind

__all__ = [
    "ConfigLoader",
    "ConfigRuntime",
    "ConfigRuntimeSettings",
    "Snapshot",
    "activate",
    "current_snapshot",
    "deciding",
    "get_runtime",
    "install",
    "policy_of",
    "setup",
    "shadow_decide",
    "stricter_policy",
    "stricter_requirement",
    "submission_label",
]

STATE_KEY = "vibesoar_config_runtime"


def get_runtime(app: FastAPI) -> ConfigRuntime | None:
    runtime = getattr(app.state, STATE_KEY, None)
    return runtime if isinstance(runtime, ConfigRuntime) else None


def _engine_sessions() -> AbstractAsyncContextManager[AsyncSession]:
    return AsyncSession(get_engine(), expire_on_commit=False)


def sessions_for(app: FastAPI) -> Sessions | None:
    """The sessions the app's requests use; ``None`` for a test app without a database."""
    override = app.dependency_overrides.get(get_session)
    if override is not None:
        if inspect.isasyncgenfunction(override) and not inspect.signature(override).parameters:
            return asynccontextmanager(override)
        return None
    if app.dependency_overrides:
        return None
    return _engine_sessions


def default_loader(app: FastAPI) -> ConfigLoader | None:
    sessions = sessions_for(app)
    if sessions is None:
        return None
    return ConfigLoader(sessions=sessions, kind=ConfigProcessKind.API)


def install(app: FastAPI, loader: LoaderFactory) -> ConfigRuntime:
    """Add the middleware; ``loader(app)`` runs with the lifespan, from the first request
    on (once per app)."""
    existing = get_runtime(app)
    if existing is not None:
        return existing
    runtime = ConfigRuntime(app, loader)
    setattr(app.state, STATE_KEY, runtime)
    app.add_middleware(PolicySnapshotMiddleware, runtime=runtime)
    previous = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        runtime.serving = True
        try:
            async with previous(application):
                yield
        finally:
            await runtime.shutdown()

    app.router.lifespan_context = lifespan
    return runtime


def setup(app: FastAPI) -> None:
    """Discovery hook called by ``create_app``."""
    install(app, default_loader)
