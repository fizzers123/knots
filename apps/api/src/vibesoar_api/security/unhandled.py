"""Unhandled errors are logged once, by KNOTS, without their text (AN-069, NFR-07, NFR-15).

Starlette's ``ServerErrorMiddleware`` answers an unhandled error with the generic 500
(``security._unhandled``) and then re-raises it, so that the server logs it. Uvicorn
would log the whole traceback, and a database error's text carries its SQL, its
parameters and a constraint's DETAIL, which can hold row values.

:class:`UnhandledErrorMiddleware` is the outermost layer of the API. It keeps an error
from reaching the server: it writes one structured line, ``unhandled error``, with the
exception class, the class chain, the module and line of every frame, the request id,
the method and the route template, and never the message, the SQL, the parameters, the
locals or the request path. An error that arrives before any answer started (one raised
by an outer middleware) gets the generic 500 here.

The lifespan (AN-080) installs the event loop's value-free handler and logs a failed
startup or shutdown once, ``startup failed`` / ``shutdown failed``, by class, chain,
SQLSTATE and reason code; the traceback text Starlette hands uvicorn to print is emptied,
and the error is re-raised so uvicorn still stops (``Application startup failed``). The
class chain and the frames come from ``vibesoar_db.logs``, the one formatter of the API
and the worker.
"""

import asyncio
import uuid
from typing import Final

import structlog
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from vibesoar_api.kernel.errors import error_response
from vibesoar_api.security.headers import ENFORCED
from vibesoar_contracts.enums import ErrorCode
from vibesoar_db.logs import (
    MAX_CHAIN,
    MAX_FRAMES,
    class_chain,
    error_fields,
    frame_places,
    install_loop_handler,
)

__all__ = [
    "MAX_CHAIN",
    "MAX_FRAMES",
    "REQUEST_ID_HEADER",
    "UnhandledErrorMiddleware",
    "class_chain",
    "frame_places",
    "generic_500",
    "request_id",
]

log = structlog.get_logger("vibesoar.security")

REQUEST_ID_KEY: Final = "vibesoar.request_id"
REQUEST_ID_HEADER: Final = "X-Request-Id"
WEBSOCKET_INTERNAL_ERROR: Final = 1011


def request_id(scope: Scope) -> str:
    """The request's id, minted by :class:`UnhandledErrorMiddleware` (a fresh uuid4)."""
    value = scope.get(REQUEST_ID_KEY)
    if isinstance(value, str):
        return value
    minted = str(uuid.uuid4())
    scope[REQUEST_ID_KEY] = minted
    return minted


def generic_500(scope: Scope) -> JSONResponse:
    """The generic ``ErrorResponse`` with the request id; the body names nothing."""
    response = error_response(500, ErrorCode.INTERNAL, "Internal server error")
    response.headers[REQUEST_ID_HEADER] = request_id(scope)
    return response


def _route(scope: Scope) -> str | None:
    path: object = getattr(scope.get("route"), "path", None)
    return path if isinstance(path, str) else None


def log_unhandled(exc: BaseException, scope: Scope) -> None:
    """Logs AN-069's keys exactly (AN-066's tests hold them): the class, the chain, the frames."""
    fields = error_fields(exc)
    log.error(
        "unhandled error",
        error=fields["error"],
        chain=fields["chain"],
        frames=fields["frames"],
        request_id=request_id(scope),
        method=scope.get("method") if scope["type"] == "http" else scope["type"],
        route=_route(scope),
    )


class UnhandledErrorMiddleware:
    """Outermost: logs every unhandled error of a request once, cleanly, and swallows it."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._lifespan(scope, receive, send)
            return
        if scope["type"] not in {"http", "websocket"}:
            await self.app(scope, receive, send)
            return
        request_id(scope)
        answered = False
        closed = False

        async def tracking(message: Message) -> None:
            nonlocal answered, closed
            if message["type"] in {"http.response.start", "websocket.accept"}:
                answered = True
            if message["type"] == "websocket.close":
                closed = True
            await send(message)

        try:
            await self.app(scope, receive, tracking)
        except Exception as exc:
            log_unhandled(exc, scope)
            if scope["type"] == "websocket":
                if not closed:
                    await send({"type": "websocket.close", "code": WEBSOCKET_INTERNAL_ERROR})
            elif not answered:
                await _answer_generic(scope, receive, send)

    async def _lifespan(self, scope: Scope, receive: Receive, send: Send) -> None:
        install_loop_handler(asyncio.get_running_loop())
        phase = "startup"

        async def textless(message: Message) -> None:
            nonlocal phase
            if message["type"] in {"lifespan.startup.failed", "lifespan.shutdown.failed"}:
                message = {**message, "message": ""}
            elif message["type"] == "lifespan.startup.complete":
                phase = "shutdown"
            await send(message)

        try:
            await self.app(scope, receive, textless)
        except Exception as exc:
            log.error(f"{phase} failed", **error_fields(exc))
            raise


async def _answer_generic(scope: Scope, receive: Receive, send: Send) -> None:
    """Outside the security headers middleware: the 500 carries the enforced headers itself."""

    async def with_headers(message: Message) -> None:
        if message["type"] == "http.response.start":
            extra = [
                (name.lower().encode("latin-1"), value.encode("latin-1"))
                for name, value in (*ENFORCED.items(), ("Cache-Control", "no-store"))
            ]
            message = {**message, "headers": [*message.get("headers", []), *extra]}
        await send(message)

    await generic_500(scope)(scope, receive, with_headers)
