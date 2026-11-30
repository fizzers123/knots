"""AN-084: the role probe names why it could not check the role, by reason code only.

The probe's own failures (a check that outran its timeout, a login without a row in
``pg_roles``) carry AN-080's codes ``database_timeout`` and ``database_role_missing``; a
failed connection carries the database's code. ``describe()``, which every probe line
logs, holds the code and the SQLSTATE, never a part of the database URL.
"""

import asyncio
import json
import os
import secrets
import socket
from collections.abc import AsyncIterator
from dataclasses import dataclass

import psycopg
import pytest
from sqlalchemy.engine import make_url

from vibesoar_db.dbrole import (
    DbRolePosture,
    RoleCheckTimeoutError,
    RoleNotFoundError,
    database_probe,
    describe,
    unknown_posture,
)
from vibesoar_db.logs import StartupReason, reason_code
from vibesoar_db.settings import DbSettings


@dataclass(frozen=True)
class Marked:
    """A database URL with a marker in its user, password, host and database name."""

    marker: str

    def url(self, *, port: int, hostaddr: str | None = None, host: str | None = None) -> str:
        name = host if host is not None else f"h-{self.marker}.example"
        query = f"?hostaddr={hostaddr}" if hostaddr is not None else ""
        return (
            f"postgresql://user_{self.marker}:{self.marker}@{name}:{port}/db_{self.marker}{query}"
        )


@pytest.fixture
def marked() -> Marked:
    return Marked(f"cid{secrets.token_hex(8)}")


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


def _server() -> tuple[str, int]:
    """The test server's address, for a URL whose host name is the marker."""
    url = make_url(
        os.environ.get("VIBESOAR_TEST_DATABASE_URL") or DbSettings().database_url.get_secret_value()
    )
    host, port = url.host or "127.0.0.1", url.port or 5432
    try:
        with psycopg.connect(
            url.set(drivername="postgresql").render_as_string(hide_password=False),
            connect_timeout=3,
        ):
            pass
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    return socket.gethostbyname(host), port


@pytest.fixture
async def silent_server() -> AsyncIterator[int]:
    """A port that accepts the connection and never answers."""
    held: list[asyncio.StreamWriter] = []

    async def hold(_: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        held.append(writer)

    server = await asyncio.start_server(hold, "127.0.0.1", 0)
    port: int = server.sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        for writer in held:
            writer.close()
        server.close()
        await server.wait_closed()


def _logged(posture: DbRolePosture) -> str:
    return json.dumps(describe(posture))


def test_the_probe_timeout_maps_to_database_timeout() -> None:
    assert reason_code(RoleCheckTimeoutError()) == StartupReason.DATABASE_TIMEOUT.value
    assert StartupReason.DATABASE_TIMEOUT.value == "database_timeout"


def test_a_login_without_a_role_row_maps_to_database_role_missing() -> None:
    assert reason_code(RoleNotFoundError()) == StartupReason.DATABASE_ROLE_MISSING.value
    assert StartupReason.DATABASE_ROLE_MISSING.value == "database_role_missing"


def test_a_bare_timeout_elsewhere_keeps_no_code() -> None:
    """Only the probe's own timeout is a database timeout: an HTTP timeout is not."""
    assert reason_code(TimeoutError()) is None


def test_an_unknown_posture_names_the_class_and_the_code() -> None:
    posture = unknown_posture(RoleNotFoundError())
    assert posture.status == "unknown"
    assert describe(posture) == {
        "role": None,
        "status": "unknown",
        "violations": [],
        "error": "RoleNotFoundError",
        "reason": "database_role_missing",
        "sqlstate": None,
    }


async def test_a_check_that_outruns_its_timeout_is_database_timeout(
    marked: Marked, silent_server: int
) -> None:
    url = marked.url(port=silent_server, hostaddr="127.0.0.1")
    posture = await database_probe(url, timeout_seconds=0.5)()
    assert posture.status == "unknown"
    assert posture.error == "RoleCheckTimeoutError"
    assert posture.reason == "database_timeout"
    assert marked.marker not in _logged(posture)


async def test_a_refused_connection_is_database_unreachable(marked: Marked) -> None:
    url = marked.url(port=_free_port(), hostaddr="127.0.0.1")
    posture = await database_probe(url)()
    assert posture.error == "OperationalError"
    assert posture.reason == "database_unreachable"
    assert marked.marker not in _logged(posture)


async def test_an_unknown_host_is_database_unreachable(marked: Marked) -> None:
    posture = await database_probe(marked.url(port=5432))()
    assert posture.reason == "database_unreachable"
    assert marked.marker not in _logged(posture)


async def test_a_refused_login_is_database_authentication_failed(marked: Marked) -> None:
    address, port = _server()
    posture = await database_probe(marked.url(port=port, hostaddr=address))()
    assert posture.reason == "database_authentication_failed"
    assert marked.marker not in _logged(posture)


async def test_a_checked_role_has_no_reason(database_url: str) -> None:
    posture = await database_probe(database_url)()
    assert posture.error is None
    assert (posture.reason, posture.sqlstate) == (None, None)
    details = describe(posture)
    assert details["reason"] is None
    assert details["sqlstate"] is None
