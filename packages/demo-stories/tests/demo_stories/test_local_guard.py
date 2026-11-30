"""LR-9: the live reset, ``scripts/demo_flows.py`` and the reset script touch only a local
demo database, judged on the parameters libpq will really use and on the demo marker.

The review's PoC: ``postgresql://...@localhost/vibesoar?host=prod-db.bank.example`` passed
the old ``urlsplit().hostname`` check while libpq connects to ``prod-db.bank.example``.
"""

import os
import secrets
from collections.abc import Iterator

import psycopg
import pytest
from psycopg import sql
from sqlalchemy.engine import make_url

from vibesoar_db.settings import DbSettings
from vibesoar_demo_stories.live.adapters import (
    DEMO_MARKER,
    NotLocalError,
    SqlStore,
    local_target,
    require_demo_database,
    require_local,
)
from vibesoar_demo_stories.live.driver import LiveError

PASSWORD = "pw-not-to-be-shown"  # noqa: S105 - a fake, checked to stay out of messages


@pytest.mark.parametrize(
    "url",
    [
        f"postgresql://vibesoar:{PASSWORD}@localhost/vibesoar?host=prod-db.bank.example",
        f"postgresql://vibesoar:{PASSWORD}@localhost/vibesoar?HOST=prod-db.bank.example",
        f"postgresql+psycopg://vibesoar:{PASSWORD}@127.0.0.1/vibesoar?hostaddr=192.0.2.10",
        f"postgresql://vibesoar:{PASSWORD}@127.0.0.1/vibesoar?service=prod",
        f"postgresql://vibesoar:{PASSWORD}@localhost,db.bank.example/vibesoar",
        f"postgresql://vibesoar:{PASSWORD}@db.bank.example:5432/vibesoar",
        f"postgresql://vibesoar:{PASSWORD}@192.0.2.10/vibesoar",
        pytest.param(f"postgresql://vibesoar:{PASSWORD}@/vibesoar", id="a socket, or PGHOST"),
        f"postgresql://vibesoar:{PASSWORD}@localhost./vibesoar",
        f"mysql://vibesoar:{PASSWORD}@127.0.0.1/vibesoar",
        "not a url",
    ],
)
def test_refuses_what_libpq_would_not_reach_locally(url: str) -> None:
    with pytest.raises(NotLocalError) as caught:
        local_target(url, environ={})
    assert PASSWORD not in str(caught.value)
    with pytest.raises(LiveError):
        require_local(url)


@pytest.mark.parametrize("variable", ["PGHOSTADDR", "PGSERVICE"])
def test_refuses_environment_that_moves_the_connection(variable: str) -> None:
    url = f"postgresql://vibesoar:{PASSWORD}@127.0.0.1/vibesoar"
    with pytest.raises(NotLocalError, match=variable):
        local_target(url, environ={variable: "prod"})


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("postgresql://vibesoar:x@127.0.0.1:5432/vibesoar", "127.0.0.1"),
        ("postgresql+psycopg://vibesoar:x@localhost/vibesoar", "localhost"),
        ("postgresql://vibesoar:x@[::1]:15432/vibesoar", "::1"),
    ],
)
def test_accepts_loopback(url: str, host: str) -> None:
    target = local_target(url, environ={})
    assert (target.host, target.user, target.database) == (host, "vibesoar", "vibesoar")
    assert target.conninfo.startswith("postgresql://")


def _server() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture
def scratch() -> Iterator[str]:
    server = _server()
    name = f"vibesoar_test_lr9_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        yield make_url(server).set(database=name).render_as_string(hide_password=False)
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _mark(url: str, marker: str) -> None:
    target = make_url(url)
    with psycopg.connect(_server(), autocommit=True) as admin:
        admin.execute(
            sql.SQL("COMMENT ON DATABASE {} IS {}").format(
                sql.Identifier(str(target.database)), sql.Literal(marker)
            )
        )


async def test_the_demo_marker_is_read_from_the_database_itself(scratch: str) -> None:
    if local_target(scratch).host not in {"127.0.0.1", "localhost", "::1"}:
        pytest.skip("the test server is not local")
    with pytest.raises(NotLocalError, match="no demo marker"):
        require_demo_database(scratch)
    store = SqlStore(scratch)
    try:
        with pytest.raises(LiveError, match="no demo marker"):
            await store.highest_number()
        _mark(scratch, "something else")
        with pytest.raises(NotLocalError, match="no demo marker"):
            require_demo_database(scratch)
        _mark(scratch, DEMO_MARKER)
        assert require_demo_database(scratch).database == make_url(scratch).database
        await store.ensure_demo()
    finally:
        await store.aclose()
