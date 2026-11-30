"""The real API, started the way it runs (``python -m vibesoar_api``), with routes that
fail on the database. Started as a subprocess by ``test_unhandled_log.py`` (AN-069).

``AN069_MARKER`` is a value only the database errors carry: in a constraint's DETAIL, in
the statement's parameters and in a local of the failing frame. ``AN069_MODE=startup``
makes the app's startup fail with ``AN069_STARTUP_REASON`` as the error's text, raised as
:class:`StartupRefusedError` (a reason code of its own); ``AN069_MODE=config`` raises the
config runtime's ``ContentUnavailableError`` with that text instead (AN-080). The
``an080`` route leaves a failing task and a failing callback to the event loop.

The main block sets up logging as ``python -m vibesoar_api`` does before ``main()`` (AN-080).
"""

import asyncio
import gc
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from enum import StrEnum

from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api import __main__ as entry
from vibesoar_api.config_runtime.core.content import ContentUnavailableError
from vibesoar_api.kernel.db import SessionDep, get_engine
from vibesoar_api.main import app
from vibesoar_db.logs import configure_process_logging

MARKER = os.environ["AN069_MARKER"]
TWICE = "INSERT INTO an069_marker (k) VALUES (:k)"
TWICE_DEFERRED = "INSERT INTO an069_marker_deferred (k) VALUES (:k)"


@app.get("/api/v1/an069/in-route")
async def fails_in_the_route(session: SessionDep) -> dict[str, bool]:
    value = MARKER
    for _ in range(2):
        await session.execute(text(TWICE), {"k": value})
    return {"ok": True}


@app.get("/api/v1/an069/at-commit")
async def fails_at_commit(session: SessionDep) -> dict[str, bool]:
    """The deferred constraint fails at ``COMMIT``, after the route returned its answer."""
    value = MARKER
    for _ in range(2):
        await session.execute(text(TWICE_DEFERRED), {"k": value})
    return {"ok": True}


@app.get("/api/v1/an069/streaming")
async def fails_while_streaming() -> StreamingResponse:
    async def chunks() -> AsyncIterator[bytes]:
        yield b"["
        value = MARKER
        async with AsyncSession(get_engine()) as session, session.begin():
            for _ in range(2):
                await session.execute(text(TWICE), {"k": value})
        yield b"]"

    return StreamingResponse(chunks(), media_type="application/json")


async def _fails_unwatched(value: str) -> None:
    raise ValueError(value)


def _raises(value: str) -> None:
    raise ValueError(value)


@app.get("/api/v1/an080/fire-and-forget")
async def leaves_failures_to_the_loop() -> dict[str, bool]:
    """A task nobody awaits and a callback, both failing with the marker in their text
    (the callback also in its arguments, which asyncio's own line would print)."""
    loose = asyncio.create_task(_fails_unwatched(MARKER))
    await asyncio.sleep(0.05)
    del loose
    gc.collect()
    asyncio.get_running_loop().call_soon(_raises, MARKER)
    await asyncio.sleep(0.05)
    return {"ok": True}


class StartupRefusal(StrEnum):
    REFUSED = "an069_startup_refused"


class StartupRefusedError(RuntimeError):
    def __init__(self, text: str) -> None:
        self.reason = StartupRefusal.REFUSED
        super().__init__(text)


def _fail_at_startup(application: FastAPI, error: type[Exception]) -> None:
    previous = application.router.lifespan_context

    @asynccontextmanager
    async def lifespan(inner: FastAPI) -> AsyncIterator[None]:
        reason = os.environ["AN069_STARTUP_REASON"]
        if reason:
            raise error(reason)
        async with previous(inner):
            yield

    application.router.lifespan_context = lifespan


if __name__ == "__main__":
    configure_process_logging()
    mode = os.environ.get("AN069_MODE")
    if mode == "startup":
        _fail_at_startup(app, StartupRefusedError)
    elif mode == "config":
        _fail_at_startup(app, ContentUnavailableError)
    entry.main()
