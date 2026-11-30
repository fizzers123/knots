"""A fresh database per test session, migrated to head and dropped afterwards.

Copied from ``packages/db/tests/conftest.py``. The server comes from
VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL (``.env``). Without a reachable
server the DB tests skip, unless VIBESOAR_REQUIRE_DB=1 (set in CI).
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import delete
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import EntityKind
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings

USERS = {
    "jmeier": "Jana Meier",
    "rkeller": "R. Keller",
    "avogel": "A. Vogel",
    "msteiner": "M. Steiner",
    "rhuber": "R. Huber",
}
"""Login to display name, as the AD inventory would have put them into the graph."""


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


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """The demo users in the graph (with their UPN aliases), clean outbox and providers."""
    engine = async_engine(database_url)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session, session.begin():
        for table in (db.OutboxEvent, db.Decision, db.EntityAlias, db.Entity, db.StepProvider):
            await session.execute(delete(table))
        for login, name in USERS.items():
            entity_id = f"user:{login}"
            session.add(
                db.Entity(
                    id=entity_id,
                    kind=EntityKind.USER,
                    display_name=name,
                    attributes={"department": "from AD", "title": "kept"},
                    sources=["active-directory"],
                )
            )
            await session.flush()
            for alias in (entity_id, f"user:{login}@privatbank.example"):
                session.add(
                    db.EntityAlias(alias=alias, entity_id=entity_id, source="active-directory")
                )
    yield factory
    await engine.dispose()
