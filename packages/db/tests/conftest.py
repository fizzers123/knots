"""Each test session gets a fresh database, migrated to head, dropped afterwards.

The server comes from VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``).
Without a reachable server the tests skip, unless VIBESOAR_REQUIRE_DB=1 (set in CI).
"""

import os
import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date

import psycopg
import pytest
from alembic.script import ScriptDirectory
from psycopg import sql
from sqlalchemy import Engine
from sqlalchemy.engine import make_url

from vibesoar_db.engine import sync_engine
from vibesoar_db.migrate import alembic_config, upgrade
from vibesoar_db.settings import DbSettings


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _with_database(url: str, name: str) -> str:
    return make_url(url).set(database=name).render_as_string(hide_password=False)


SERVER_UTC_DAY = "SELECT (now() AT TIME ZONE 'UTC')::date"
"""The day on the server's clock, as the migrations compute it (``bronze_ensure_partitions``)."""


def server_utc_day(conn: psycopg.Connection[tuple[object, ...]]) -> date:
    row = conn.execute(SERVER_UTC_DAY).fetchone()
    assert row is not None
    day = row[0]
    assert isinstance(day, date)
    return day


@dataclass(frozen=True)
class MigratedDatabase:
    """The session's database and the UTC day its migration began."""

    url: str
    migrated_on: date


@pytest.fixture(scope="session")
def migrated_database() -> Iterator[MigratedDatabase]:
    server = _server_url()
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        migrated_on = server_utc_day(admin)
    url = _with_database(server, name)
    try:
        upgrade(url)
        yield MigratedDatabase(url, migrated_on)
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture(scope="session")
def database_url(migrated_database: MigratedDatabase) -> str:
    return migrated_database.url


@pytest.fixture(scope="session")
def migrated_on(migrated_database: MigratedDatabase) -> date:
    """The UTC day, on the server's clock, before the session's migration ran.

    A test of what a migration made at "today" compares with this day, never with the clock
    when the test runs: a session that crosses UTC midnight would otherwise expect the next
    day's state (AN-091)."""
    return migrated_database.migrated_on


@pytest.fixture(scope="session")
def head(database_url: str) -> str:
    """The one head of the migration chain. Tests compare with it, never with a number, so
    a new migration does not have to edit them."""
    heads = ScriptDirectory.from_config(alembic_config(database_url)).get_heads()
    assert len(heads) == 1, f"the migration chain has one head, not {heads}"
    return heads[0]


@pytest.fixture(scope="session")
def engine(database_url: str) -> Iterator[Engine]:
    engine = sync_engine(database_url)
    yield engine
    engine.dispose()


@pytest.fixture
def conn(database_url: str) -> Iterator[psycopg.Connection[tuple[object, ...]]]:
    """A psycopg connection whose work is rolled back after the test."""
    with psycopg.connect(
        make_url(database_url).set(drivername="postgresql").render_as_string(hide_password=False)
    ) as connection:
        yield connection
        connection.rollback()
