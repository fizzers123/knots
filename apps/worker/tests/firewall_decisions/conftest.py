"""SM-011 worker test world: a throwaway database (smoke seed), a throwaway git
repository with the shipped KNOTS Simple firewall flows, and sessions as the owner and as
``app_rw``. Test packages do not import each other, so this is a trimmed copy of the
``decision_flows`` world."""

import os
import secrets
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
    DECISION_POINT_STAGES,
    DecisionPoint,
    FlowEnvironment,
    FlowRunStatus,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_worker.flows.store import VersionRef
from vibesoar_worker.signals import normalisers

normalisers.reset()

ROOT = Path(__file__).resolve().parents[4]
FLOWS = ROOT / "flows"
ADMIN1 = "admin1@privatbank.example"
ADMIN2 = "admin2@privatbank.example"
Sessions = async_sessionmaker[AsyncSession]


def server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


PROD_ELSEWHERE = "postgresql://vibesoar@prod-db.invalid:5432/vibesoar"
"""The PROD database is never the test server (the scenario server check, LR-8)."""


@pytest.fixture(autouse=True)
def prod_database_elsewhere(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_TEST_DATABASE_URL", server_url())
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", PROD_ELSEWHERE)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = server_url()
    name = f"vibesoar_test_sm011_{secrets.token_hex(4)}"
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
    "TRUNCATE decisions, canary_runs, scenario_runs, shadow_runs, signal_flow_origins, "
    "flow_runs, flow_versions, flows, outbox, procrastinate_jobs, provenance, entities CASCADE"
)
"""Flow, decision and graph data; the smoke users and groups stay."""


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    engine = async_engine(database_url)
    makers = async_sessionmaker(engine, expire_on_commit=False)
    async with makers() as session, session.begin():
        await session.execute(text(RESET))
    yield makers
    await engine.dispose()


@pytest.fixture
async def sessions(database_url: str, owner: Sessions) -> AsyncIterator[Sessions]:
    """Sessions as ``app_rw``, like the worker."""
    engine = async_engine(database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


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
        for path in sorted(folder.rglob("*")):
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


async def register(
    owner: Sessions,
    repo: Repo,
    flow_id: str,
    commit: str,
    *,
    point: DecisionPoint,
    version: int = 1,
    enabled: bool = True,
) -> VersionRef:
    """Register ``commit`` as the PROD version of a decision flow, like sync, test,
    deploy and promote would (deployed by ``admin1``, promoted by ``admin2``)."""
    repository = repo.repository()
    notebook_bytes = repository.read(commit, flow_id, "flow.ipynb")
    test_bytes = repository.read(commit, flow_id, "test_flow.py")
    at = datetime(2026, 10, 30, 12, tzinfo=UTC)
    stage = DECISION_POINT_STAGES[point][1]
    async with owner() as session, session.begin():
        if await session.get(db.Flow, flow_id) is None:
            session.add(
                db.Flow(
                    id=flow_id,
                    name=flow_id,
                    stage=stage,
                    decision_point=point,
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
                notebook_sha256=sha256(notebook_bytes),
                test_sha256=sha256(test_bytes),
                author_id="admin1",
                committed_at=at,
                test_passed=True,
                tests_run=1,
                tests_failed=0,
                coverage_percent=Decimal(100),
                test_ran_at=at,
                environment=FlowEnvironment.TEST,
                deployed_by="admin1",
                deployed_at=at,
                status=FlowVersionStatus.IN_TEST,
            )
        )
        await session.flush()
        session.add(
            db.FlowRun(
                flow_id=flow_id,
                version=version,
                environment=RunEnvironment.TEST,
                started_at=at,
                ended_at=at,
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
                promoted_at=at,
            )
        )
        flow = await session.get(db.Flow, flow_id)
        assert flow is not None
        flow.enabled = enabled
    return VersionRef(
        flow_id=flow_id,
        version=version,
        commit_sha=commit,
        notebook_sha256=sha256(notebook_bytes),
        test_sha256=sha256(test_bytes),
        stage=stage,
        source_id=None,
        status=FlowVersionStatus.IN_PROD,
        decision_point=point,
    )
