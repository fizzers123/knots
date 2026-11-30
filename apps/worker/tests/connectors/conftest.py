"""Fixtures of the loader tests (``support.py`` holds the helpers).

``definitions/`` holds ADR 0018 section 4's version 1 of ``defender-xdr`` (a source) and
``defender-endpoint`` (actions and queries); CN-013 writes the full baseline under
``connectors/``. Every other content product has no folder here, so it is refused.
"""

import os
import shutil
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from secrets import token_hex

import psycopg
import pytest
from psycopg import sql
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_connectors_mock import ensure_dev_secrets
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import User
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_worker import connectors
from vibesoar_worker.connectors import budgets as rate_budgets

from .support import APPROVER, DEFINITIONS, SECOND_APPROVER, Recorder, world_transport_for


@pytest.fixture(autouse=True)
def no_active_loader() -> Iterator[None]:
    connectors.activate(None)
    yield
    connectors.activate(None)


@pytest.fixture(autouse=True)
def fresh_rate_budgets() -> Iterator[None]:
    """Every test starts and ends with empty process rate budgets (NB-094). A test that
    builds the process runtime (``loader.notebooks()``) declares the shipped capabilities'
    budgets into them; a later test's detection service, which reads the process's
    budgets by default, would then pace its polls on the real clock while the test moves
    its own (the merge check's ``test_notebook_detection`` on 2026-11-12)."""
    rate_budgets.install(None)
    yield
    rate_budgets.install(None)


@pytest.fixture
def baseline_dir(tmp_path: Path) -> Path:
    root = tmp_path / "connectors"
    shutil.copytree(DEFINITIONS, root)
    return root


@pytest.fixture
def secrets_file(tmp_path: Path) -> Path:
    path = tmp_path / "dev-secrets.json"
    ensure_dev_secrets(path)
    return path


@pytest.fixture
def world(secrets_file: Path, tmp_path: Path) -> Recorder:
    """A fresh PROD world, recorded."""
    return Recorder(world_transport_for(secrets_file, tmp_path))


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    """A fresh database per session, the pattern of ``tests/actions/conftest.py``."""
    server = _server_url()
    name = f"vibesoar_test_{token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        engine = sync_engine(url)
        try:
            with Session(engine) as session, session.begin():
                run_scenario("smoke", session)
                for user_id in (APPROVER, SECOND_APPROVER):
                    session.add(User(id=user_id, display_name=user_id, roles=["approver"]))
        finally:
            engine.dispose()
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = async_engine(database_url)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()
