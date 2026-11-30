"""Each test session gets a fresh database, migrated to head, seeded and dropped afterwards.

Copied from ``packages/db/tests/conftest.py``. The server comes from
VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``). Without a reachable
server the tests skip, unless VIBESOAR_REQUIRE_DB=1 (set in CI).
"""

import json
import os
import secrets
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import psycopg
import pytest
from psycopg import sql
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_connector_sdk import DevFileSecretsProvider
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import User
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings

REQUESTER = "smoke-analyst"
APPROVER = "smoke-approver"
SECOND_APPROVER = "smoke-approver-two"
TICKET = "SEC-INC-0001"


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _with_database(url: str, name: str) -> str:
    return make_url(url).set(database=name).render_as_string(hide_password=False)


def _seed(url: str) -> None:
    engine = sync_engine(url)
    try:
        with Session(engine) as session, session.begin():
            run_scenario("smoke", session)
            for user_id in (APPROVER, SECOND_APPROVER):
                session.add(User(id=user_id, display_name=user_id, roles=["approver"]))
    finally:
        engine.dispose()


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
        _seed(url)
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
def psycopg_url(database_url: str) -> str:
    return make_url(database_url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = async_engine(database_url)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.fixture
def token() -> str:
    """A random credential, generated per test, never committed."""
    return secrets.token_urlsafe(24)


@pytest.fixture
def provider(tmp_path: Path, token: str) -> DevFileSecretsProvider:
    path = tmp_path / "dev-secrets.json"
    path.write_text(json.dumps({"fake-edr/api-token": token}), encoding="utf-8")
    return DevFileSecretsProvider(path)
