"""SM-010 acceptance: with ``flows/simple-ueba`` in PROD the UEBA run scores through the
flow in the flow sandbox, and the stored score names the flow version (S6); the
promotion canary passes; a broken PROD version falls back to the KNOTS default.

A database of its own per test (flows registered here must not leak elsewhere), a
throwaway git repository with the shipped flow, the demo mocks of SEC-INC-48213.
"""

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
from sqlalchemy import select, update
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import Connector, ConnectorRegistry
from vibesoar_contracts.content_tests import CanaryRunStatus, CanaryStepName, CanaryTrigger
from vibesoar_contracts.decisions import DecisionStatus, FallbackReason
from vibesoar_contracts.enums import EntityKind, Role
from vibesoar_contracts.flows import (
    DecisionPoint,
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings
from vibesoar_worker.canary.definitions import default_catalog
from vibesoar_worker.canary.injector import UnavailableInjector
from vibesoar_worker.canary.runner import CanaryRunner
from vibesoar_worker.flows import decisions
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.ueba import UebaService
from vibesoar_worker.ueba.models import RESTRICTED_ATTRIBUTE, UEBA_ATTRIBUTE

from .fakes import NOW, demo_suite

ROOT = Path(__file__).resolve().parents[4]
FLOW = "simple-ueba"
POINT = DecisionPoint.UEBA_USER_RISK
NO_FILE_ACTIVITY_SOURCE_IN_THE_DEMO_MOCKS = "unavailable"
Sessions = async_sessionmaker[AsyncSession]
USERS = {"jmeier": "Jana Meier", "msteiner": "M. Steiner", "rkeller": "R. Keller"}


def _server() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture
def flow_database_url() -> Iterator[str]:
    server = _server()
    name = f"vibesoar_test_ueba_{secrets.token_hex(4)}"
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
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def world(flow_database_url: str) -> AsyncIterator[Sessions]:
    engine = async_engine(flow_database_url)
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    async with sessions() as session, session.begin():
        for login in ("admin1", "admin2"):
            await session.merge(
                db.User(id=login, display_name=login, roles=[Role.PLATFORM_ADMIN.value])
            )
        for login, name in USERS.items():
            await session.merge(
                db.Entity(
                    id=f"user:{login}",
                    kind=EntityKind.USER,
                    display_name=name,
                    attributes={},
                    sources=["active-directory"],
                )
            )
    yield sessions
    await engine.dispose()


@dataclass
class Repo:
    path: Path

    def git(self, *args: str) -> str:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.path),
            "GIT_AUTHOR_NAME": "admin1",
            "GIT_AUTHOR_EMAIL": "admin1@privatbank.example",
            "GIT_COMMITTER_NAME": "admin1",
            "GIT_COMMITTER_EMAIL": "admin1@privatbank.example",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        done = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(self.path), *args],  # noqa: S607 - git from PATH
            capture_output=True,
            env=env,
            check=True,
        )
        return done.stdout.decode().strip()

    def commit_flow(self, notebook: bytes | None = None) -> str:
        folder = self.path / "flows" / FLOW
        folder.mkdir(parents=True, exist_ok=True)
        source = ROOT / "flows" / FLOW
        (folder / "flow.ipynb").write_bytes(notebook or (source / "flow.ipynb").read_bytes())
        (folder / "test_flow.py").write_bytes((source / "test_flow.py").read_bytes())
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "simple-ueba")
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    path = tmp_path / "flows-repo"
    path.mkdir()
    found = Repo(path)
    found.git("init", "-q", "-b", "main")
    return found


async def promote(sessions: Sessions, repo: Repo, commit: str, version: int) -> None:
    """Register ``commit`` as the PROD version, as sync, test, deploy (admin1) and
    promotion (admin2) would; the API's own life cycle is the demo setup's and SM-001's."""
    repository = LocalGitRepository(repo.path)
    notebook = repository.read(commit, FLOW, "flow.ipynb")
    test = repository.read(commit, FLOW, "test_flow.py")
    at = datetime(2026, 10, 30, 12, tzinfo=UTC)
    async with sessions() as session, session.begin():
        if await session.get(db.Flow, FLOW) is None:
            session.add(
                db.Flow(
                    id=FLOW,
                    name="KNOTS Simple UEBA",
                    stage=FlowStage.SCORE,
                    decision_point=POINT,
                    repository_path=f"flows/{FLOW}/",
                    enabled=False,
                )
            )
            await session.flush()
        else:
            await session.execute(
                update(db.FlowVersion)
                .where(db.FlowVersion.flow_id == FLOW)
                .values(status=FlowVersionStatus.RETIRED, environment=FlowEnvironment.NONE)
            )
        session.add(
            db.FlowVersion(
                flow_id=FLOW,
                version=version,
                commit_sha=commit,
                branch="main",
                notebook_sha256=sha256(notebook),
                test_sha256=sha256(test),
                author_id="admin1",
                committed_at=at,
                test_passed=True,
                tests_run=10,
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
                flow_id=FLOW,
                version=version,
                environment=RunEnvironment.TEST,
                started_at=at,
                ended_at=at,
                status=FlowRunStatus.SUCCEEDED,
                input_count=3,
                output_count=3,
                rejected_count=0,
            )
        )
        await session.flush()
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.flow_id == FLOW, db.FlowVersion.version == version)
            .values(
                status=FlowVersionStatus.IN_PROD,
                environment=FlowEnvironment.PROD,
                promoted_by="admin2",
                promoted_at=at,
            )
        )
        flow = await session.get(db.Flow, FLOW)
        assert flow is not None
        flow.enabled = True


async def service(sessions: Sessions, repo: Repo) -> UebaService:
    suite = await demo_suite()
    registry = ConnectorRegistry()
    connectors: list[Connector] = [suite.active_directory, suite.entra_id, suite.defender_endpoint]
    for connector in connectors:
        await registry.register(connector)
    flows = FlowRunner(sessions, LocalGitRepository(repo.path), SandboxSettings())
    return UebaService(sessions, registry, now=lambda: NOW, flows=flows)


async def attributes(sessions: Sessions, entity_id: str) -> dict[str, object]:
    async with sessions() as session:
        row = await session.get(db.Entity, entity_id, populate_existing=True)
        assert row is not None
        return dict(row.attributes)


async def test_the_flow_in_prod_scores_jana_14_and_the_score_names_the_version(
    world: Sessions, repo: Repo
) -> None:
    """The context (HR) is gone once decided. The promotion canary is decided by the PROD
    version as the definition expects, and never lands on an entity. With no new activity
    the next run asks for nothing and writes nothing."""
    commit = repo.commit_flow()
    await promote(world, repo, commit, 1)
    ueba = await service(world, repo)

    summary = await ueba.run()

    assert sorted(summary.requested) == sorted(USERS)
    assert summary.pending == []
    jana = await attributes(world, "user:jmeier")
    public = jana[UEBA_ATTRIBUTE]
    assert isinstance(public, dict)
    assert (public["score"], public["verdict"], public["band"]) == (14, "likely_victim", "low")
    assert public["weightsVersion"] == "simple-ueba v1"
    decision = public["decision"]
    assert isinstance(decision, dict)
    assert (decision["status"], decision["flowId"], decision["version"]) == (
        "decided",
        FLOW,
        1,
    )
    assert decision["commitSha"] == commit
    assert [f["status"] for f in public["factors"] if isinstance(f, dict)] == [
        "observed",
        NO_FILE_ACTIVITY_SOURCE_IN_THE_DEMO_MOCKS,
        "observed",
        "restricted",
        "observed",
    ]
    envelope = jana[RESTRICTED_ATTRIBUTE]
    assert isinstance(envelope, dict)
    assert envelope["needToKnow"] == "hr"
    async with world() as session:
        rows = list(await session.scalars(select(db.Decision).where(db.Decision.point == POINT)))
    assert {(r.status, r.flow_id, r.flow_version) for r in rows} == {
        (DecisionStatus.DECIDED, FLOW, 1)
    }
    context_gone_once_decided = all(r.input is None for r in rows)
    assert context_gone_once_decided

    definition = default_catalog().for_flow(FLOW)
    assert definition is not None
    runner = decisions.DecisionRunner(ueba.flow_runner())

    async def pump() -> None:
        await runner.decide_pending(POINT)

    canaries = CanaryRunner(world, UnavailableInjector("decision canaries inject nothing"))
    run = await canaries.run(
        definition, CanaryTrigger.PROMOTION, version=1, pump=pump, poll_seconds=0
    )
    assert run.status is CanaryRunStatus.PASSED, run.steps
    steps = {s.name: s.status.value for s in run.steps}
    assert steps[CanaryStepName.DECISION_RECORDED] == "passed"
    async with world() as session:
        canary = list(await session.scalars(select(db.Decision).where(db.Decision.testing)))
        entities = list(await session.scalars(select(db.Entity.id)))
    assert [(c.status, c.flow_version) for c in canary] == [(DecisionStatus.DECIDED, 1)]
    canary_entities = [e for e in entities if e.startswith("user:canary")]
    assert not canary_entities

    again = await ueba.run()
    assert (again.requested, again.stored) == ([], [])


async def test_a_broken_prod_version_falls_back_to_the_knots_default(
    world: Sessions, repo: Repo
) -> None:
    """The run fails as a whole: held (LR-7), nothing is stored while it is pending. After
    its attempts (here one) every item falls back to the KNOTS default (in the worker, the
    decision task and the sweep do this). The next run shows the KNOTS default's score
    while its own request is held again."""
    good = (ROOT / "flows" / FLOW / "flow.ipynb").read_text()
    broken = good.replace(
        '"for user in knots.batch():\\n",', '"raise RuntimeError(\\"broken\\")\\n",'
    )
    assert broken != good
    commit = repo.commit_flow(broken.encode())
    await promote(world, repo, commit, 2)
    ueba = await service(world, repo)
    settings = decisions.DecisionSettings(max_attempts=1, retry_seconds=0)

    summary = await ueba.run()
    assert sorted(summary.pending) == sorted(USERS), summary
    assert summary.stored == []
    runner = decisions.DecisionRunner(ueba.flow_runner(), settings=settings)
    for _ in range(5):
        async with world() as session, session.begin():
            await session.execute(update(db.Decision).values(not_before=None))
        await runner.decide_pending(POINT)
    async with world() as session:
        left = list(
            await session.scalars(
                select(db.Decision.status).where(
                    db.Decision.testing.is_(False), db.Decision.status == DecisionStatus.PENDING
                )
            )
        )
    assert left == []
    summary = await ueba.run()
    assert "user:jmeier" in summary.stored
    jana = await attributes(world, "user:jmeier")
    public = jana[UEBA_ATTRIBUTE]
    assert isinstance(public, dict)
    assert public["score"] == 14
    assert public["weightsVersion"] == "ueba-lite-1"
    decision = public["decision"]
    assert isinstance(decision, dict)
    assert (decision["status"], decision["fallbackReason"], decision["flowId"]) == (
        "fallback",
        FallbackReason.RUN_FAILED.value,
        None,
    )
