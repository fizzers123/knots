"""The per-request snapshot: every request decides with one RBAC version.

The middleware reads the loader's snapshot once, when the request starts, and binds it for
the whole request: ``active_policy()`` is the loaded version's ``PolicySet``, the kernel's
``policyVersion`` is its label (so every outbox event and audit record of the request,
the sign-in included, names the rules that decided it), and the candidate in TEST, if
any, is there for shadow evaluation. A promotion during a request changes nothing for it.

With no loadable RBAC version (G16) every request but ``/healthz`` and ``/readyz`` is
answered 503: a broken document never means "allow". A domain of ``scope.SCOPED`` (``sla``,
``compliance``) with nothing loadable refuses only the routes that need it (FT-093,
NFR-12): they check it themselves (``scope.require_domain``), every other route answers.
"""

import asyncio
from collections.abc import Callable

from fastapi import FastAPI
from starlette.types import ASGIApp, Receive, Scope, Send

from vibesoar_api.config_runtime.core.context import activate
from vibesoar_api.config_runtime.core.loader import ConfigLoader
from vibesoar_api.config_runtime.core.state import CODE, Snapshot
from vibesoar_api.config_runtime.scope import blocks_every_request
from vibesoar_api.kernel.errors import error_response
from vibesoar_api.kernel.events import bind_policy_version, unbind_policy_version
from vibesoar_contracts.enums import ErrorCode

EXEMPT_PATHS = frozenset({"/healthz", "/readyz"})
UNAVAILABLE_REASON = "config_unavailable"


type LoaderFactory = Callable[[FastAPI], ConfigLoader | None]


class ConfigRuntime:
    """What the app's requests read.

    The loader is created when the first request arrives while the app's lifespan runs,
    not when the lifespan starts: a test harness sets its ``dependency_overrides`` (its
    own database) after starting the app, and the loader must read that database, never
    the one of the default settings. The first request waits for the first load.
    Without a lifespan no loader runs (a test app): the code's rules decide.
    """

    def __init__(self, app: FastAPI, factory: LoaderFactory) -> None:
        self.app = app
        self.factory = factory
        self.loader: ConfigLoader | None = None
        self.serving = False
        self.resolved = False
        self.stop = asyncio.Event()
        self.task: asyncio.Task[None] | None = None
        self._lock: asyncio.Lock | None = None

    def snapshot(self) -> Snapshot:
        """``code`` while no loader runs (a test app without a database)."""
        return CODE if self.loader is None else self.loader.snapshot()

    def blocks_every_request(self, snapshot: Snapshot) -> bool:
        """Whether ``snapshot`` refuses every request (RBAC or an unscoped domain has
        nothing loadable), or only the routes of its scoped domains (FT-093)."""
        rbac = None if self.loader is None else self.loader.own_snapshot()
        return blocks_every_request(snapshot, rbac)

    async def ensure_started(self) -> None:
        if self.resolved or not self.serving:
            return
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            if self._started_meanwhile():
                return
            loader = self.factory(self.app)
            if loader is not None:
                await loader.start()
                self.loader = loader
                self.task = asyncio.create_task(loader.run(self.stop), name="config-runtime")
            self.resolved = True

    def _started_meanwhile(self) -> bool:
        """Another request resolved the loader while this one waited for the lock."""
        return self.resolved

    async def shutdown(self) -> None:
        self.serving = False
        self.stop.set()
        if self.task is not None:
            await self.task


class PolicySnapshotMiddleware:
    def __init__(self, app: ASGIApp, *, runtime: ConfigRuntime) -> None:
        self.app = app
        self.runtime = runtime

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return
        await self.runtime.ensure_started()
        snapshot = self.runtime.snapshot()
        if (
            not snapshot.available
            and scope.get("path") not in EXEMPT_PATHS
            and self.runtime.blocks_every_request(snapshot)
        ):
            response = error_response(
                503,
                ErrorCode.INTERNAL,
                "The access rules are unavailable",
                {"reason": UNAVAILABLE_REASON},
            )
            await response(scope, receive, send)
            return
        token = bind_policy_version(snapshot.label)
        try:
            with activate(snapshot):
                await self.app(scope, receive, send)
        finally:
            unbind_policy_version(token)
