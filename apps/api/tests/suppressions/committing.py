"""The harness of the suppressions' commit-before-answer test (AN-064, as BD-011, BD-012).

The request's session commits after the response is sent (``kernel/db.py``). The test runs
the suppression routes with the production ``get_session`` and ``get_authorized_session``
on a scratch database of its own, as ``app_rw`` (row level security applies, as in
production), and without the app's middleware, so the order is exact: ``post_and_read``
reads on a second connection while the answer's last body chunk is being sent, before the
session's own commit could run. A route that commits before it answers passes; one that
leaves the commit to the session fails (the 404 of AN-090 step B, run 3).
"""

import asyncio
import json
import os
import secrets
from collections.abc import Awaitable, Callable, Iterator, Mapping

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy.engine import make_url
from starlette.types import Message

from vibesoar_db.migrate import upgrade

from .conftest import _server_url

USER_HEADER = "x-test-user"
"""Who calls: the test app's principal comes from this header (``conftest.PEOPLE``)."""

Answer = tuple[int, object]
Read = Callable[[object], Awaitable[Answer]]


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


async def post_and_read(
    app: FastAPI, path: str, body: Mapping[str, object], user: str, read: Read
) -> tuple[int, object, Answer]:
    """POSTs ``body`` as ``user`` and runs ``read`` (given the answer) while the answer's
    last chunk is being sent; the status, the answer and what ``read`` saw."""
    payload = json.dumps(body).encode()
    answered = asyncio.Event()
    requested = False
    status = 0
    chunks: list[bytes] = []
    seen: list[Answer] = []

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
                seen.append(await read(json.loads(b"".join(chunks))))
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
            (USER_HEADER.encode(), user.encode()),
        ],
        "client": ("127.0.0.1", 50000),
        "server": ("test", 80),
    }
    await app(scope, receive, send)
    return status, json.loads(b"".join(chunks)), seen[0]


async def get(app: FastAPI, path: str, user: str) -> Answer:
    """GET ``path`` as ``user``: a request of its own (its own session and connection)."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        response = await http.get(path, headers={USER_HEADER: user})
    answer: object = response.json()
    return response.status_code, answer


def as_dict(answer: object) -> dict[str, object]:
    assert isinstance(answer, dict), answer
    return {str(k): v for k, v in answer.items()}


def value_at(answer: object, *keys: str) -> object:
    """``answer[keys[0]][keys[1]]...``, each level a JSON object."""
    found = answer
    for key in keys:
        found = as_dict(found)[key]
    return found
