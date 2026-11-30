"""Throwaway databases, migrated to head and dropped afterwards (pattern of packages/db).

The server comes from VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``).
Without a reachable server the tests skip, unless VIBESOAR_REQUIRE_DB=1 (set in CI).
"""

import os
import secrets
from collections.abc import Callable, Iterator
from typing import Protocol

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import Engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from vibesoar_db.engine import sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import OutboxEvent
from vibesoar_db.settings import DbSettings


class MakeEvent(Protocol):
    def __call__(
        self,
        *,
        event_type: str = ...,
        aggregate_type: str = ...,
        aggregate_id: str = ...,
        actor_id: str | None = ...,
        payload: dict[str, object] | None = ...,
    ) -> OutboxEvent: ...


type Tamper = Callable[[Session, str], None]


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _with_database(url: str, name: str) -> str:
    return make_url(url).set(database=name).render_as_string(hide_password=False)


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


def _create_database() -> Iterator[str]:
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
    url = _with_database(server, name)
    try:
        upgrade(url)
        yield url
    finally:
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    """Shared by the tests that roll back their work."""
    yield from _create_database()


@pytest.fixture
def fresh_database_url() -> Iterator[str]:
    """A database of its own, for tests that commit (the audit log cannot be cleaned)."""
    yield from _create_database()


@pytest.fixture(scope="session")
def engine(database_url: str) -> Iterator[Engine]:
    engine = sync_engine(database_url)
    yield engine
    engine.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    """A session whose work is rolled back after the test."""
    with Session(engine) as session:
        session.begin()
        yield session
        session.rollback()


def _make_event(
    *,
    event_type: str = "ticket.transitioned",
    aggregate_type: str = "ticket",
    aggregate_id: str = "SEC-INC-48213",
    actor_id: str | None = "rkeller",
    payload: dict[str, object] | None = None,
) -> OutboxEvent:
    return OutboxEvent(
        event_type=event_type,
        aggregate_type=aggregate_type,
        aggregate_id=aggregate_id,
        actor_id=actor_id,
        payload=payload if payload is not None else {"toState": "contained"},
    )


@pytest.fixture
def add_events(session: Session) -> Callable[[int], list[OutboxEvent]]:
    def add(count: int) -> list[OutboxEvent]:
        events = [_make_event(aggregate_id=f"SEC-INC-{48213 + i}") for i in range(count)]
        session.add_all(events)
        session.flush()
        return events

    return add


@pytest.fixture
def make_event() -> MakeEvent:
    return _make_event


def _tamper(session: Session, statement: str) -> None:
    """Change ``audit_log`` as the owner, bypassing the append-only trigger (test only)."""
    session.execute(text("RESET ROLE"))
    session.execute(text("ALTER TABLE audit_log DISABLE TRIGGER audit_log_append_only"))
    session.execute(text(statement))
    session.execute(text("ALTER TABLE audit_log ENABLE TRIGGER audit_log_append_only"))


@pytest.fixture
def tamper() -> Tamper:
    return _tamper
