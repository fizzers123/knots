"""AN-088: a scratch database with the procrastinate schema the bank runs (migration 0003's
vendored file), dropped afterwards. The database tests skip without a server
(``VIBESOAR_REQUIRE_DB=1`` makes them fail)."""

import os
import secrets
from collections.abc import Iterator
from pathlib import Path
from typing import Final

import psycopg
import pytest
from psycopg import sql
from sqlalchemy.engine import make_url

import vibesoar_db
from vibesoar_db.settings import DbSettings

SCHEMA: Final = (
    Path(vibesoar_db.__file__).parent / "migrations" / "sql" / "procrastinate-3.10.0.sql"
)


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="package")
def conninfo() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_an088_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name, drivername="postgresql")
    rendered = url.render_as_string(hide_password=False)
    try:
        with psycopg.connect(rendered, autocommit=True) as connection:
            connection.execute(SCHEMA.read_bytes())
        yield rendered
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
def database(conninfo: str) -> str:
    with psycopg.connect(conninfo, autocommit=True) as connection:
        connection.execute(
            "TRUNCATE procrastinate_periodic_defers, procrastinate_events, procrastinate_jobs, "
            "procrastinate_workers RESTART IDENTITY CASCADE"
        )
    return conninfo
