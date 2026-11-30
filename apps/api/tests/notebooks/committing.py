"""The harness of the commit-before-answer tests (BD-011, BD-012).

The request's session commits after the response is sent (``kernel/db.py``). These tests
run the routes with the production ``get_session`` on a scratch database of their own and
without the app's middleware, so the order is exact: ``post_and_read`` reads the change on a
second connection while the answer's last body chunk is being sent, before the session's
own commit could run. A route that commits before it answers passes; one that leaves the
commit to the session fails.

``cloned_database`` gives each test a fresh copy of a seeded template (``CREATE DATABASE
... TEMPLATE``), so a test drives its own life cycle from the start without the others'
versions. The worker's results are written through ``autocommit_session``: each statement
is committed at once, as the worker's own transaction would be before the next request.
"""

import asyncio
import json
import secrets
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager

import psycopg
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool
from starlette.types import Message

from vibesoar_db.settings import sqlalchemy_url

from .conftest import _server_url

Read = Callable[[], Awaitable[str | None]]
Seed = Callable[[AsyncSession], Awaitable[None]]


async def post_and_read(
    app: FastAPI, path: str, body: Mapping[str, object], read: Read
) -> tuple[int, object, str | None]:
    """POSTs ``body`` and runs ``read`` while the answer's last chunk is being sent."""
    payload = json.dumps(body).encode()
    answered = asyncio.Event()
    requested = False
    status = 0
    chunks: list[bytes] = []
    seen: list[str | None] = []

    async def receive() -> Message:
        nonlocal requested
        if not requested:
            requested = True
            return {"type": "http.request", "body": payload, "more_body": False}
        await answered.wait()
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = int(message["status"])
        elif message["type"] == "http.response.body":
            chunks.append(bytes(message.get("body", b"")))
            if not message.get("more_body", False):
                seen.append(await read())
                answered.set()

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": f"/api/v1{path}",
        "raw_path": f"/api/v1{path}".encode(),
        "root_path": "",
        "query_string": b"",
        "headers": [
            (b"host", b"test"),
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode()),
        ],
        "client": ("127.0.0.1", 50000),
        "server": ("test", 80),
    }
    await app(scope, receive, send)
    answer: object = json.loads(b"".join(chunks))
    return status, answer, seen[0]


def as_dict(answer: object) -> dict[str, object]:
    assert isinstance(answer, dict), answer
    return {str(k): v for k, v in answer.items()}


def as_list(answer: object) -> list[object]:
    assert isinstance(answer, list), answer
    return list(answer)


def value_at(answer: object, *keys: str) -> object:
    """``answer[keys[0]][keys[1]]...``, each level a JSON object."""
    found = answer
    for key in keys:
        found = as_dict(found)[key]
    return found


def _execute(statement: sql.Composed) -> None:
    with psycopg.connect(_server_url(), autocommit=True, connect_timeout=3) as admin:
        admin.execute(statement)


@asynccontextmanager
async def cloned_database(template_url: str, seeded: list[bool], seed: Seed) -> AsyncIterator[str]:
    """A copy of ``template_url`` (seeded by ``seed`` on first use), dropped afterwards. The
    seeding engine is disposed: no connection may stay on a template."""
    if not seeded:
        engine = create_async_engine(sqlalchemy_url(template_url), poolclass=NullPool)
        try:
            async with AsyncSession(engine, expire_on_commit=False) as s:
                await seed(s)
                await s.commit()
        finally:
            await engine.dispose()
        seeded.append(True)
    template = make_url(template_url).database
    assert template is not None
    name = f"{template}_{secrets.token_hex(3)}"
    await asyncio.to_thread(
        _execute,
        sql.SQL("CREATE DATABASE {} TEMPLATE {}").format(
            sql.Identifier(name), sql.Identifier(template)
        ),
    )
    try:
        yield make_url(template_url).set(database=name).render_as_string(hide_password=False)
    finally:
        await asyncio.to_thread(
            _execute,
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name)),
        )


def autocommit_session(engine: AsyncEngine) -> AsyncSession:
    """The worker's writes: every statement committed at once (a new connection, NullPool)."""
    return AsyncSession(
        engine.execution_options(isolation_level="AUTOCOMMIT"), expire_on_commit=False
    )
