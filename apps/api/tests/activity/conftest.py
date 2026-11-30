"""A throwaway database per test session (pattern of ``packages/db/tests/conftest.py``).

Each test starts from the same small, fictional data set. The app runs with overridden
session, principal and clock dependencies.
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg import sql
from sqlalchemy import Engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.activity.router import get_now
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.errors import ApiError
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_contracts.enums import ErrorCode
from vibesoar_db.engine import sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings, sqlalchemy_url

from .helpers import SET_ROLE_APP_RW, Harness

USERS = [
    ("rkeller", "Reto Keller", ["analyst_l2"], True),
    ("avogel", "Anna Vogel", ["incident_responder"], True),
    ("msteiner", "Marco Steiner", ["approver"], True),
    ("aaudit", "Andrea Audit", ["auditor"], True),
    ("padmin", "Pia Admin", ["platform_admin"], True),
    ("old.user", "Old User", ["analyst_l1"], False),
]
TICKETS = [
    ("SEC-INC-48213", "incident", "Malware on LAPTOP-ZH-0412", "contained", "internal"),
    ("FW-REQ-31402", "firewall_request", "Finance SMB access", "implemented", "internal"),
    ("SEC-INC-40001", "incident", "Confidential case", "new", "confidential"),
    ("SEC-INC-47702", "incident", "Client data case", "new", "cid"),
]


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _with_database(url: str, name: str) -> str:
    return make_url(url).set(database=name).render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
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
    url = _with_database(server, name)
    try:
        upgrade(url)
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture(scope="session")
def engine(database_url: str) -> Iterator[Engine]:
    engine = sync_engine(database_url)
    yield engine
    engine.dispose()


MENTIONED_READERS = ("rkeller", "avogel", "msteiner")
"""Mentions notify only people who can already read the ticket (security review L1): the
readers mentioned in these tests work in SOC L2."""


@pytest.fixture
def seeded(engine: Engine) -> Engine:
    """Reset the business tables and insert the fixed data set.

    ``activity_entry_versions`` is append-only even for the owner; only the test reset
    lifts its triggers, inside this one transaction.
    """
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE activity_entry_versions DISABLE TRIGGER USER"))
        conn.execute(
            text(
                "TRUNCATE outbox, notifications, activity_entry_versions, activity_entries, "
                "entities, tickets, group_members, assignment_groups, users CASCADE"
            )
        )
        conn.execute(text("ALTER TABLE activity_entry_versions ENABLE TRIGGER USER"))
        for user_id, name, roles, active in USERS:
            conn.execute(
                text("INSERT INTO users (id, display_name, roles, active) VALUES (:i, :n, :r, :a)"),
                {"i": user_id, "n": name, "r": roles, "a": active},
            )
        conn.execute(
            text("INSERT INTO assignment_groups (id, name, capability) VALUES (:i, :n, :c)"),
            {"i": "soc-l2", "n": "SOC L2", "c": "detection"},
        )
        for ticket_id, ticket_type, title, state, cls in TICKETS:
            conn.execute(
                text(
                    "INSERT INTO tickets (id, type, title, state, priority, classification, "
                    "assignment_group_id) VALUES (:i, :t, :ti, :s, 'high', :c, 'soc-l2')"
                ),
                {"i": ticket_id, "t": ticket_type, "ti": title, "s": state, "c": cls},
            )
        for member in MENTIONED_READERS:
            conn.execute(
                text("INSERT INTO group_members (group_id, user_id) VALUES ('soc-l2', :u)"),
                {"u": member},
            )
        conn.execute(
            text(
                "INSERT INTO entities (id, kind, display_name) VALUES "
                "('firewall_rule:fw-zh-01-88', 'firewall_rule', "
                "'Rule #88 Office-Clients to Srv-Finance SMB')"
            )
        )
    return engine


@pytest.fixture
def async_engine(seeded: Engine, database_url: str) -> AsyncEngine:
    """NullPool: every session opens its own connection, in whichever event loop runs it."""
    return create_async_engine(sqlalchemy_url(database_url), poolclass=NullPool)


@pytest.fixture
async def session(async_engine: AsyncEngine) -> AsyncIterator[AsyncSession]:
    async with AsyncSession(async_engine, expire_on_commit=False) as session:
        yield session


@pytest.fixture
def as_app_rw() -> bool:
    """Requests run as the database owner, which row level security does not filter.

    A test module overrides this with ``True`` to run every request as ``app_rw``.
    """
    return False


@pytest.fixture
def api(async_engine: AsyncEngine, as_app_rw: bool) -> Iterator[Harness]:
    app = create_app()

    async def session_override() -> AsyncIterator[AsyncSession]:
        """Same commit semantics as ``kernel.db.get_session``: explicit commits allowed."""
        async with AsyncSession(async_engine, expire_on_commit=False) as s:
            try:
                if as_app_rw:
                    await s.execute(SET_ROLE_APP_RW)
                yield s
                await s.commit()
            except BaseException:
                await s.rollback()
                raise

    with TestClient(app) as client:
        harness = Harness(app=app, client=client)

        def principal_override() -> Principal:
            if harness.caller is None:
                raise ApiError(401, ErrorCode.UNAUTHENTICATED, "Authentication required")
            return harness.caller

        app.dependency_overrides[get_session] = session_override
        app.dependency_overrides[get_principal] = principal_override
        app.dependency_overrides[get_now] = lambda: harness.now
        yield harness
