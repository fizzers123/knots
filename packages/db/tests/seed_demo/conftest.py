"""A fresh database for the demo seed tests, seeded twice through ``vs-db seed demo``.

The shared database of ``packages/db/tests`` also holds the smoke scenario, so the demo
tests use their own (same server, same skip rules as the parent conftest).
"""

import os
import secrets
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import Engine
from sqlalchemy.engine import make_url

from vibesoar_db import cli
from vibesoar_db.engine import sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings

from .support import Snapshot, snapshot


@dataclass(frozen=True)
class SeededDatabase:
    """The seeded database and what the two seeds left.

    ``seeded_from`` and ``seeded_until`` are the server's clock around both seeds: a test of
    what the seed dates "now" compares with them, never with the clock when the test runs,
    which may be long after the session's seed (AN-091)."""

    url: str
    engine: Engine
    sequence_before: tuple[int, bool]
    first: Snapshot
    second: Snapshot
    seeded_from: datetime
    seeded_until: datetime


def server_now(engine: Engine) -> datetime:
    with engine.connect() as connection:
        moment = connection.exec_driver_sql("SELECT now()").scalar_one()
    assert isinstance(moment, datetime)
    return moment


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def sequence_state(engine: Engine) -> tuple[int, bool]:
    with engine.connect() as connection:
        row = connection.exec_driver_sql(
            "SELECT last_value, is_called FROM ticket_number_seq"
        ).one()
    return int(row[0]), bool(row[1])


def run_cli_seed(url: str) -> None:
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("VIBESOAR_DATABASE_URL", url)
        cli.main(["seed", "demo"])


@pytest.fixture(scope="session")
def demo_db() -> Iterator[SeededDatabase]:
    server = _server_url()
    name = f"vibesoar_test_demo_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    engine: Engine | None = None
    try:
        upgrade(url)
        engine = sync_engine(url)
        before = sequence_state(engine)
        seeded_from = server_now(engine)
        run_cli_seed(url)
        first = snapshot(engine)
        run_cli_seed(url)
        second = snapshot(engine)
        seeded_until = server_now(engine)
        yield SeededDatabase(url, engine, before, first, second, seeded_from, seeded_until)
    finally:
        if engine is not None:
            engine.dispose()
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )
