"""LV-012 worker test world (the flow_runs world, copied: test packages do not import
each other): a throwaway database, a throwaway git repository of flows, and
helpers to register versions like the API does.

Importing ``vibesoar_worker.flows`` registers the flow normalisers for every source;
this conftest resets the registry right away, so test packages collected later (the
signal intake tests) see the built-in normalisers. Tests that need the flow normalisers
install them with their own runtime (fixture ``flow_normalisers``).
"""

import os
import secrets
import shutil
import subprocess
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import psycopg
import pytest
from knots.notebook import sha256
from knots.repository import LocalGitRepository
from psycopg import sql
from sqlalchemy import event, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

import vibesoar_worker.flows  # noqa: F401 - registers the flow normalisers, reset below
from vibesoar_contracts.enums import Role
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.flows.store import VersionRef
from vibesoar_worker.signals import normalisers

normalisers.reset()

ROOT = Path(__file__).resolve().parents[4]
FLOWS = ROOT / "flows"
ADMIN1 = "admin1@privatbank.example"
ADMIN2 = "admin2@privatbank.example"
ANALYST = "rkeller@privatbank.example"
STRANGER = "someone@elsewhere.example"
Sessions = async_sessionmaker[AsyncSession]


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


PROD_ELSEWHERE = "postgresql://vibesoar@prod-db.invalid:5432/vibesoar"
"""Where these tests say the PROD database is: never the test server, which the worker
refuses as a scenario server when it is the PROD one (LR-8)."""


@pytest.fixture(autouse=True)
def prod_database_elsewhere(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_TEST_DATABASE_URL", _server_url())
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", PROD_ELSEWHERE)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_lv012w_{secrets.token_hex(4)}"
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
                for login, role in (
                    ("admin1", Role.PLATFORM_ADMIN),
                    ("admin2", Role.PLATFORM_ADMIN),
                    ("lead1", Role.SOC_LEAD),
                ):
                    session.merge(db.User(id=login, display_name=login, roles=[role.value]))
        finally:
            engine.dispose()
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


RESET = (
    "TRUNCATE scenario_runs, shadow_runs, automation_runs, automation_rules, signal_flow_origins, "
    "flow_runs, flow_versions, "
    "flows, signals, "
    "signal_intake_counters, signal_source_cursors, outbox, ticket_services, "
    "service_instances, services, edges, entity_aliases, entities CASCADE"
)
"""Flow data only; the smoke users and groups stay. TRUNCATE is not subject to RLS."""


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    """Sessions as the database owner, for setup and checks; flow data reset first."""
    engine = async_engine(database_url)
    makers = async_sessionmaker(engine, expire_on_commit=False)
    async with makers() as session, session.begin():
        await session.execute(text(RESET))
    yield makers
    await engine.dispose()


def app_rw_sessions(database_url: str) -> Sessions:
    """Sessions as ``app_rw``, like the worker (an engine of their own)."""
    engine = async_engine(database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    return async_sessionmaker(engine, expire_on_commit=False)


@pytest.fixture
async def sessions(database_url: str, owner: Sessions) -> AsyncIterator[Sessions]:
    makers = app_rw_sessions(database_url)
    yield makers
    bind = makers.kw["bind"]
    await bind.dispose()


@dataclass
class Repo:
    path: Path

    def git(self, *args: str, email: str = ADMIN1) -> str:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.path),
            "GIT_AUTHOR_NAME": email.split("@")[0],
            "GIT_AUTHOR_EMAIL": email,
            "GIT_COMMITTER_NAME": email.split("@")[0],
            "GIT_COMMITTER_EMAIL": email,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        done = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(self.path), *args],  # noqa: S607 - git from PATH in a test repository
            capture_output=True,
            env=env,
            check=True,
        )
        return done.stdout.decode().strip()

    def write(self, flow_id: str, name: str, data: bytes) -> None:
        target = self.path / "flows" / flow_id / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def copy_flow(self, flow_id: str) -> None:
        """The flow's notebook, test and scenarios (with their payloads)."""
        for name in ("flow.ipynb", "test_flow.py"):
            self.write(flow_id, name, (FLOWS / flow_id / name).read_bytes())
        folder = FLOWS / flow_id / "scenarios"
        for path in sorted(folder.rglob("*")) if folder.is_dir() else []:
            if path.is_file():
                self.write(flow_id, str(path.relative_to(folder.parent)), path.read_bytes())

    def commit(self, message: str, *, email: str = ADMIN1) -> str:
        self.git("add", "-A", email=email)
        self.git("commit", "-q", "-m", message, email=email)
        return self.git("rev-parse", "HEAD", email=email)

    def repository(self) -> LocalGitRepository:
        return LocalGitRepository(self.path)


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    path = tmp_path / "flows-repo"
    path.mkdir()
    repo = Repo(path)
    repo.git("init", "-q", "-b", "main")
    return repo


@pytest.fixture
def runner(sessions: Sessions, repo: Repo) -> FlowRunner:
    return FlowRunner(sessions, repo.repository(), SandboxSettings())


async def register(
    owner: Sessions,
    repo: Repo,
    flow_id: str,
    commit: str,
    *,
    stage: FlowStage = FlowStage.NORMALISE,
    source_id: str | None = None,
    status: FlowVersionStatus = FlowVersionStatus.IN_PROD,
    enabled: bool = True,
    version: int = 1,
    author: str = "admin1",
) -> VersionRef:
    """Register ``commit`` of ``flow_id`` as a version, like sync, test, deploy and promote
    would (a sufficient report, deployed and promoted by ``admin2``). A version reaches PROD
    only after a clean TEST run (migration 0013): registered in TEST, run, promoted."""
    repository = repo.repository()
    notebook = repository.read(commit, flow_id, "flow.ipynb")
    test = repository.read(commit, flow_id, "test_flow.py")
    now = datetime(2026, 10, 30, 12, tzinfo=UTC)
    environment = {
        FlowVersionStatus.IN_PROD: FlowEnvironment.PROD,
        FlowVersionStatus.IN_TEST: FlowEnvironment.TEST,
    }.get(status, FlowEnvironment.NONE)
    deployed = status in (FlowVersionStatus.IN_TEST, FlowVersionStatus.IN_PROD)
    promoted = status is FlowVersionStatus.IN_PROD
    first = FlowVersionStatus.IN_TEST if promoted else status
    environment = FlowEnvironment.TEST if promoted else environment
    sufficient = status is not FlowVersionStatus.DRAFT
    async with owner() as session, session.begin():
        if await session.get(db.Flow, flow_id) is None:
            session.add(
                db.Flow(
                    id=flow_id,
                    name=flow_id,
                    stage=stage,
                    source_id=source_id,
                    repository_path=f"flows/{flow_id}/",
                    enabled=False,
                )
            )
            await session.flush()
        session.add(
            db.FlowVersion(
                flow_id=flow_id,
                version=version,
                commit_sha=commit,
                branch="main",
                notebook_sha256=sha256(notebook),
                test_sha256=sha256(test),
                author_id=author,
                committed_at=now,
                test_passed=True if sufficient else None,
                tests_run=3 if sufficient else None,
                tests_failed=0 if sufficient else None,
                coverage_percent=Decimal(100) if sufficient else None,
                test_ran_at=now if sufficient else None,
                environment=environment,
                deployed_by="admin1" if deployed else None,
                deployed_at=now if deployed else None,
                status=first,
            )
        )
        if promoted:
            await session.flush()
            session.add(
                db.FlowRun(
                    flow_id=flow_id,
                    version=version,
                    environment=RunEnvironment.TEST,
                    started_at=now,
                    ended_at=now,
                    status=FlowRunStatus.SUCCEEDED,
                    input_count=1,
                    output_count=1,
                    rejected_count=0,
                )
            )
            await session.flush()
            await session.execute(
                update(db.FlowVersion)
                .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == version)
                .values(
                    status=FlowVersionStatus.IN_PROD,
                    environment=FlowEnvironment.PROD,
                    promoted_by="admin2",
                    promoted_at=now,
                )
            )
        flow = await session.get(db.Flow, flow_id)
        assert flow is not None
        flow.enabled = enabled
    return VersionRef(
        flow_id=flow_id,
        version=version,
        commit_sha=commit,
        notebook_sha256=sha256(notebook),
        test_sha256=sha256(test),
        stage=stage,
        source_id=source_id,
        status=status,
    )


def copy_tree(source: Path, target: Path) -> None:
    shutil.copytree(source, target, dirs_exist_ok=True)


def notebook(
    *code: str,
    parameters: str | None = None,
    name: str = "Test flow",
    stage: str = "normalise",
    source_id: str | None = "defender-xdr",
) -> bytes:
    """A flow notebook from code cells (and an optional ``parameters`` cell first)."""
    import json

    cells: list[dict[str, object]] = [
        {"cell_type": "markdown", "metadata": {}, "source": "# A test flow", "id": "md"}
    ]
    if parameters is not None:
        cells.append(
            {
                "cell_type": "code",
                "metadata": {"tags": ["parameters"]},
                "source": parameters,
                "outputs": [],
                "execution_count": None,
                "id": "params",
            }
        )
    for index, source in enumerate(code):
        cells.append(
            {
                "cell_type": "code",
                "metadata": {},
                "source": source,
                "outputs": [],
                "execution_count": None,
                "id": f"c{index}",
            }
        )
    meta = {"name": name, "stage": stage, "sourceId": source_id}
    document = {
        "cells": cells,
        "metadata": {
            "kernelspec": {"name": "python3", "display_name": "Python 3", "language": "python"},
            "knots": meta,
        },
        "nbformat": 4,
        "nbformat_minor": 5,
    }
    return json.dumps(document).encode()
