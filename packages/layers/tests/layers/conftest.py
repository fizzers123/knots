"""A throwaway database per test session (migrated to head, dropped afterwards), sessions
as ``app_rw`` under row level security in system scope (like the worker), sessions as
the bootstrap login for setup, checks and tampering, and a log capture over every test.

The server comes from VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``).
Without a reachable server the database tests skip, unless VIBESOAR_REQUIRE_DB=1 (CI).

Every test's items carry marker values in their payload, entity ids and transport ids
(:data:`MARKERS`); the autouse fixture fails a test whose log lines show any of them.
"""

import logging
import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator, Mapping, MutableMapping
from datetime import UTC, datetime, timedelta
from typing import Final

import psycopg
import pytest
import structlog
from psycopg import sql
from pydantic import JsonValue
from sqlalchemy import event
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings
from vibesoar_layers.bronze import BronzeItem

Sessions = async_sessionmaker[AsyncSession]

MARKERS: Final = ("MARKER-PAYLOAD", "marker.person", "MARKER-TRANSPORT", "MARKER-TITLE")
"""Values that must never reach a log line or an exception message (LG13)."""


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _yesterdays_partition(url: str) -> None:
    """BD-008: yesterday's Bronze partition exists, as on a system that keeps them 7 days
    ahead. A fresh database has today's on; ``hours_ago(5)`` is yesterday from 00:00 to
    05:00 UTC. Serially an earlier file of the session (``test_sealing``) creates it by
    writing; on a pytest-xdist worker that file may run on another worker."""
    with psycopg.connect(_libpq(url), autocommit=True) as conn:
        conn.execute("SELECT bronze_ensure_partitions((now() AT TIME ZONE 'UTC')::date - 1, 1)")


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(_libpq(server), autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        _yesterdays_partition(url)
        yield url
    finally:
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    """Sessions as the bootstrap login (a superuser in development): setup and checks."""
    engine = async_engine(database_url)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[Sessions]:
    """Sessions as ``app_rw`` in system scope: what the worker uses."""
    engine = async_engine(database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield system_sessions(engine)
    await engine.dispose()


@pytest.fixture
def source() -> str:
    """A source of this test only (undeclared, so its ceiling is ``cid``)."""
    return f"src-{secrets.token_hex(4)}"


def payload(size: int = 0, **extra: JsonValue) -> dict[str, JsonValue]:
    """A payload with marker values; ``size`` pads it to about that many bytes."""
    body: dict[str, JsonValue] = {
        "title": "MARKER-TITLE credential stealer on LAPTOP-ZH-0412",
        "user": {"mail": "marker.person@corp.example", "name": "Zoë Ärni"},
        "ip": "203.0.113.47",
        "score": 87,
        "nested": {"b": [1, 2, {"z": True, "a": None}], "a": "MARKER-PAYLOAD"},
    }
    body.update(extra)
    if size:
        body["pad"] = "x" * max(0, size - 300)
    return body


def item(
    source_id: str,
    *,
    received_at: datetime | None = None,
    item_id: uuid.UUID | None = None,
    body: Mapping[str, JsonValue] | None = None,
    outcome: BronzeOutcome = BronzeOutcome.EMITTED,
    reason: str | None = None,
    testing: bool = False,
    transport_id: str | None = None,
) -> BronzeItem:
    received = received_at if received_at is not None else datetime.now(UTC)
    return BronzeItem(
        id=item_id if item_id is not None else uuid.uuid4(),
        source_id=source_id,
        event_kind="alert",
        occurred_at=received - timedelta(minutes=1),
        received_at=received,
        outcome=outcome,
        step=BronzeStep.BUILTIN,
        transport_id=transport_id or f"MARKER-TRANSPORT-{secrets.token_hex(6)}",
        payload=body if body is not None else payload(),
        entity_ids=("user:marker.person@corp.example", "ip:203.0.113.47"),
        reason=reason,
        connector_version=2,
        request_name="alerts",
        testing=testing,
    )


def hours_ago(hours: int) -> datetime:
    """A moment in the middle of the whole UTC hour ``hours`` before this one."""
    now = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
    return now - timedelta(hours=hours) + timedelta(minutes=17)


@pytest.fixture(autouse=True)
def logs(caplog: pytest.LogCaptureFixture) -> Iterator[list[MutableMapping[str, object]]]:
    """Every structlog entry of the test. Fails the test if a log line names a payload, a
    title or an entity key."""
    caplog.set_level(logging.DEBUG)
    with structlog.testing.capture_logs() as entries:
        yield entries
    lines = [repr(e) for e in entries] + [r.getMessage() for r in caplog.records]
    leaked = [m for m in MARKERS for line in lines if m in line]
    assert not leaked, f"values in logs: {sorted(set(leaked))}"
