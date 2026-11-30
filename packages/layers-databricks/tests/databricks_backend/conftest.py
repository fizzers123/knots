"""The Databricks backend against the mock world's model (LY-030), in process.

- A throwaway database per test session (migrated to head, dropped afterwards); every
  test runs inside one rolled-back transaction as ``app_rw`` (``rolled_back``), so tests
  never see each other's rows. The server comes from VIBESOAR_TEST_DATABASE_URL, else
  VIBESOAR_DATABASE_URL; without one the database tests skip (unless VIBESOAR_REQUIRE_DB=1).
- ``lakehouse``: the mock world's app with its lakehouse, served through
  ``httpx.ASGITransport`` (real HTTP requests, no socket), on a manual clock.
- ``adapter``: the real ``DatabricksAdapter`` wired to it: the broker, the egress policy
  (``mock-world`` only), the dev secrets of the fixture (the shipper's client secret), and
  a settle step that runs the model's ingest and retention jobs (the bank's jobs, with
  KNOTS' retention) before the backend's side is read.

The shipper is the adapter's default client id, LY-033's per-environment principal
``sp-knots-shipper-prod``.
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from datetime import datetime
from pathlib import Path
from typing import Final

import psycopg
import pytest
from psycopg import sql
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_connector_sdk.broker import EgressPolicy
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings
from vibesoar_layers.conformance.builtin import rolled_back
from vibesoar_layers.settings import BronzeSettings
from vibesoar_layers_databricks.adapter import DatabricksAdapter
from vibesoar_layers_databricks.settings import DatabricksSettings
from vibesoar_layers_databricks.transport import Recorder
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld, lakehouse_world

Sessions = async_sessionmaker[AsyncSession]
RETENTION_DAYS: Final = 14


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_databricks_{secrets.token_hex(4)}"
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
        yield url
    finally:
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def engine(database_url: str) -> AsyncIterator[AsyncEngine]:
    created = async_engine(database_url)
    yield created
    await created.dispose()


@pytest.fixture
async def sessions(engine: AsyncEngine) -> AsyncIterator[Sessions]:
    """One rolled-back transaction as ``app_rw`` (what ``vs-layers`` and the worker use)."""
    async with rolled_back(engine) as created:
        yield created


@pytest.fixture
def lakehouse(tmp_path: Path) -> LakehouseWorld:
    return lakehouse_world(tmp_path)


class ModelJobs:
    """The settle step against the model: the ingest job and, after ``purge(before)``,
    one run of the retention job with that horizon (the bank's ``knots-retention``, run
    once after the request; KNOTS holds no ``MODIFY``)."""

    def __init__(self, world: LakehouseWorld, recorder: Recorder) -> None:
        self.world = world
        self.recorder = recorder
        self.purges: list[datetime] = []

    async def __call__(self, purge_before: datetime | None = None) -> None:
        self.world.run_ingest()
        if purge_before is not None:
            self.purges.append(purge_before)
            self.world.run_retention(purge_before)


def settings_for(world: LakehouseWorld, **overrides: object) -> DatabricksSettings:
    values: dict[str, object] = {
        "workspace_url": world.base_url,
        "token_url": world.token_url,
        "statement_poll_seconds": 0.01,
        **overrides,
    }
    return DatabricksSettings.model_validate(values)


def make_adapter(world: LakehouseWorld, **overrides: object) -> DatabricksAdapter:
    return DatabricksAdapter(
        settings_for(world, **overrides),
        secrets=world.secrets,
        egress=EgressPolicy(["mock-world"]),
        transport=world.transport,
        token_transport=world.transport,
        bronze=BronzeSettings(retention_days=RETENTION_DAYS),
        settle=lambda recorder: ModelJobs(world, recorder),
    )


@pytest.fixture
def adapter(lakehouse: LakehouseWorld) -> DatabricksAdapter:
    return make_adapter(lakehouse)
