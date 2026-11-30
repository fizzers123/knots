"""Adds the database role check to ``/readyz`` and to the app's startup.

``/readyz`` itself belongs to ``vibesoar_api.health``. This middleware answers 503
(``status: unready``) in strict mode while the role is unsafe or unknown, and otherwise adds
``checks.dbRole`` (``ok`` or ``warn``) to the health response. Details (role name,
violations) go to the log only, not to the unauthenticated endpoint.
"""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vibesoar_api.security.dbrole import PostureCache, UnsafeDatabaseRoleError, describe
from vibesoar_api.security.settings import DbRoleCheck

log = structlog.get_logger("vibesoar.security")

READYZ_PATH = "/readyz"
CHECK_NAME = "dbRole"


def check_value(mode: DbRoleCheck, status: str) -> str:
    if status == "ok":
        return "ok"
    return "warn" if mode is DbRoleCheck.WARN else status


def _json(status: int, body: dict[str, object]) -> tuple[Message, Message]:
    raw = json.dumps(body, separators=(",", ":")).encode()
    start: Message = {
        "type": "http.response.start",
        "status": status,
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(raw)).encode()),
        ],
    }
    return start, {"type": "http.response.body", "body": raw}


class ReadinessMiddleware:
    def __init__(self, app: ASGIApp, *, mode: DbRoleCheck, cache: PostureCache) -> None:
        self.app = app
        self.mode = mode
        self.cache = cache

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if (
            self.mode is DbRoleCheck.OFF
            or scope["type"] != "http"
            or scope.get("path") != READYZ_PATH
            or scope.get("method") not in {"GET", "HEAD"}
        ):
            await self.app(scope, receive, send)
            return
        posture = await self.cache.current()
        if posture.status != "ok":
            log.warning("database role check failed", mode=self.mode.value, **describe(posture))
        value = check_value(self.mode, posture.status)
        if self.mode is DbRoleCheck.STRICT and posture.status != "ok":
            for message in _json(503, {"status": "unready", "checks": {CHECK_NAME: value}}):
                await send(message)
            return
        await self._merge(scope, receive, send, value)

    async def _merge(self, scope: Scope, receive: Receive, send: Send, value: str) -> None:
        start: Message | None = None
        chunks: list[bytes] = []

        async def capture(message: Message) -> None:
            nonlocal start
            if message["type"] == "http.response.start":
                start = message
                return
            if message["type"] == "http.response.body":
                chunks.append(bytes(message.get("body", b"")))
                if not message.get("more_body", False):
                    await self._emit(send, start, b"".join(chunks), value)

        await self.app(scope, receive, capture)

    @staticmethod
    async def _emit(send: Send, start: Message | None, body: bytes, value: str) -> None:
        if start is None:
            return
        try:
            data = json.loads(body)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            await send(start)
            await send({"type": "http.response.body", "body": body})
            return
        checks = data.get("checks")
        data["checks"] = {**(checks if isinstance(checks, dict) else {}), CHECK_NAME: value}
        new_start, new_body = _json(int(start["status"]), data)
        await send(new_start)
        await send(new_body)


def install_startup_check(app: FastAPI, mode: DbRoleCheck, cache: PostureCache) -> None:
    """Wrap the app's lifespan: check the role before anything else starts."""
    if mode is DbRoleCheck.OFF:
        return
    previous = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        posture = await cache.refresh()
        details = describe(posture)
        if posture.status == "ok":
            log.info("database role check passed", **details)
        elif mode is DbRoleCheck.STRICT and posture.status == "fail":
            log.error("refusing to start: unsafe database role", **details)
            raise UnsafeDatabaseRoleError(
                "the API's database role may bypass row level security or alter the schema: "
                + ", ".join(sorted(v.value for v in posture.violations))
            )
        elif mode is DbRoleCheck.STRICT:
            log.error("database role could not be checked; /readyz stays unready", **details)
        else:
            log.warning(
                "unsafe database role (allowed in the local profile only)",
                mode=mode.value,
                **details,
            )
        async with previous(application):
            yield

    app.router.lifespan_context = lifespan
