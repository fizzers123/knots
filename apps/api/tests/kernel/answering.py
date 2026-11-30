"""The harness of the commit-before-answer sweep (AN-066, after AN-064).

The sweep runs the whole app (``create_app``: every router, the security and session
middleware) with the production ``get_session`` on a scratch database of its own, as
``app_rw`` (row level security applies, as in production). Only the principal is fixed.
:func:`spy` wraps the production session dependency without changing its scope (an
override keeps the scope of the ``Depends`` it replaces), so it sees the very order the
production dependency has: when the session opens, whether a write transaction is still
pending when the route is done, and when the session's teardown (commit or rollback) ends.
:func:`call` drives one request on the raw ASGI interface and records, per session the
request opened, whether its teardown had ended when the first byte of the answer left
(``http.response.start``) and, on another connection at the answer's last body chunk,
what became of the transaction that was pending at teardown (``pg_xact_status``).
"""

import asyncio
import json
import os
import secrets
from collections.abc import AsyncIterator, Callable, Iterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.types import Message

from vibesoar_api.kernel import db as kernel_db
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings

_PENDING = text("SELECT pg_current_xact_id_if_assigned()::text")


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def scratch_database(prefix: str) -> Iterator[str]:
    """A migrated scratch database on the test server, dropped afterwards."""
    server = _server_url()
    name = f"vibesoar_test_{prefix}_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@dataclass
class Tracked:
    """One session the request opened through ``get_session``."""

    pending: str | None = None
    """The id of the write transaction still open when the route was done, if any."""
    ended: bool = False
    """The session's teardown (commit or rollback, then close) has ended."""


@dataclass
class Spy:
    sessions: list[Tracked] = field(default_factory=list)


def spy(watch: Spy) -> Callable[[], AsyncIterator[AsyncSession]]:
    """An override of ``get_session`` that runs the production dependency inside it. Once
    the route is done and did not raise, it records what the session still has to commit."""
    production = asynccontextmanager(kernel_db.get_session)

    async def spied() -> AsyncIterator[AsyncSession]:
        tracked = Tracked()
        watch.sessions.append(tracked)
        try:
            async with production() as session:
                yield session
                tracked.pending = await session.scalar(_PENDING)
        finally:
            tracked.ended = True

    return spied


@dataclass
class Answer:
    status: int = 0
    body: bytes = b""
    opened: int = 0
    """How many sessions the request opened."""
    open_at_first_byte: int = 0
    """How many of them had not ended their teardown when the answer's first byte left."""
    pending: list[str] = field(default_factory=list)
    """The transactions pending at teardown, as another connection saw them at the last
    body chunk (``pg_xact_status``: ``committed``, ``aborted`` or ``in progress``); a
    session whose teardown had not run yet shows as ``not yet``."""
    raised: str | None = None
    """The exception class the app raised to the server (a 500 is answered first)."""

    def json(self) -> object:
        loaded: object = json.loads(self.body)
        return loaded


async def call(
    app: FastAPI,
    watch: Spy,
    observer: str,
    method: str,
    path: str,
    body: object | None = None,
    headers: Mapping[str, str] | None = None,
) -> Answer:
    """One request on the raw ASGI interface. ``observer``: a database URL for the second
    connection that looks at the pending transactions while the last chunk is sent. The
    client disconnects only once the answer is complete."""
    watch.sessions.clear()
    payload = b"" if body is None else json.dumps(body).encode()
    answer = Answer()
    requested = False
    answered = asyncio.Event()

    async def receive() -> Message:
        nonlocal requested
        if not requested:
            requested = True
            return {"type": "http.request", "body": payload, "more_body": False}
        await answered.wait()
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        if message["type"] == "http.response.start":
            answer.status = int(message["status"])
            answer.open_at_first_byte = sum(1 for t in watch.sessions if not t.ended)
        elif message["type"] == "http.response.body":
            answer.body += bytes(message.get("body", b""))
            if not message.get("more_body", False):
                answer.pending = await _seen(observer, watch.sessions)
                answered.set()

    raw = [
        (b"host", b"test"),
        (b"accept", b"application/json"),
        *((k.lower().encode(), v.encode()) for k, v in (headers or {}).items()),
    ]
    if body is not None:
        raw += [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode()),
        ]
    bare, _, query = path.partition("?")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": bare,
        "raw_path": bare.encode(),
        "root_path": "",
        "query_string": query.encode(),
        "headers": raw,
        "client": ("127.0.0.1", 50000),
        "server": ("test", 80),
    }
    try:
        await app(scope, receive, send)
        answered.set()
    except Exception as error:
        answer.raised = type(error).__name__
    answer.opened = len(watch.sessions)
    return answer


async def _seen(observer: str, sessions: list[Tracked]) -> list[str]:
    seen: list[str] = []
    ids = [t.pending for t in sessions if t.ended and t.pending is not None]
    seen += ["not yet" for t in sessions if not t.ended]
    if ids:
        async with await psycopg.AsyncConnection.connect(observer, autocommit=True) as conn:
            for xid in ids:
                row = await (
                    await conn.execute("SELECT pg_xact_status(%s::xid8)", (xid,))
                ).fetchone()
                seen.append(str(row[0]) if row else "unknown")
    return seen
