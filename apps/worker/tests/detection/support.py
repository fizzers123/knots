"""Helpers of the KNOTS Simple Detection tests: the decision runner, a flows repository
with the shipped flow, and its registration as the PROD version (as sync, test, deploy
and a promotion by another admin would leave it)."""

import os
import subprocess
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

from knots.notebook import sha256
from knots.repository import LocalGitRepository
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import Role
from vibesoar_contracts.flows import (
    DecisionPoint,
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_db import models as db
from vibesoar_worker.flows import decisions
from vibesoar_worker.flows.runner import FlowRunner
from vibesoar_worker.flows.sandbox import SandboxSettings

ROOT = Path(__file__).resolve().parents[4]
FLOW = ROOT / "flows" / "simple-detection"
FLOW_ID = "simple-detection"
Sessions = async_sessionmaker[AsyncSession]


def git(path: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(path),
        "GIT_AUTHOR_NAME": "admin1",
        "GIT_AUTHOR_EMAIL": "admin1@privatbank.example",
        "GIT_COMMITTER_NAME": "admin1",
        "GIT_COMMITTER_EMAIL": "admin1@privatbank.example",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    done = subprocess.run(  # noqa: S603 - fixed argv
        ["git", "-C", str(path), *args],  # noqa: S607 - git from the test runner's PATH
        capture_output=True,
        env=env,
        check=True,
    )
    return done.stdout.decode().strip()


def flows_repository(path: Path, *, with_flow: bool) -> tuple[LocalGitRepository, str | None]:
    """A git repository of flows; with the shipped ``simple-detection`` committed."""
    repo = path / "flows-repo"
    repo.mkdir(exist_ok=True)
    git(repo, "init", "-q", "-b", "main")
    if not with_flow:
        return LocalGitRepository(repo), None
    folder = repo / "flows" / FLOW_ID
    folder.mkdir(parents=True)
    for name in ("flow.ipynb", "test_flow.py"):
        (folder / name).write_bytes((FLOW / name).read_bytes())
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "simple-detection")
    return LocalGitRepository(repo), git(repo, "rev-parse", "HEAD")


def decision_runner(
    sessions: Sessions, path: Path, repository: LocalGitRepository | None = None
) -> decisions.DecisionRunner:
    repo = repository if repository is not None else flows_repository(path, with_flow=False)[0]
    return decisions.DecisionRunner(FlowRunner(sessions, repo, SandboxSettings()))


async def promote(owner: Sessions, repository: LocalGitRepository, commit: str) -> None:
    """``simple-detection`` v1 in PROD and enabled (deployed by admin1, promoted by admin2)."""
    notebook = repository.read(commit, FLOW_ID, "flow.ipynb")
    test = repository.read(commit, FLOW_ID, "test_flow.py")
    at = datetime(2026, 10, 30, 12, tzinfo=UTC)
    async with owner() as session, session.begin():
        for login in ("admin1", "admin2"):
            await session.merge(
                db.User(id=login, display_name=login, roles=[Role.PLATFORM_ADMIN.value])
            )
        session.add(
            db.Flow(
                id=FLOW_ID,
                name="KNOTS Simple Detection",
                stage=FlowStage.DETECT,
                decision_point=DecisionPoint.DETECTION_RULES,
                repository_path=f"flows/{FLOW_ID}/",
                enabled=False,
            )
        )
        await session.flush()
        session.add(
            db.FlowVersion(
                flow_id=FLOW_ID,
                version=1,
                commit_sha=commit,
                branch="main",
                notebook_sha256=sha256(notebook),
                test_sha256=sha256(test),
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
                flow_id=FLOW_ID,
                version=1,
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
            .where(db.FlowVersion.flow_id == FLOW_ID, db.FlowVersion.version == 1)
            .values(
                status=FlowVersionStatus.IN_PROD,
                environment=FlowEnvironment.PROD,
                promoted_by="admin2",
                promoted_at=at,
            )
        )
        flow = await session.get(db.Flow, FLOW_ID)
        assert flow is not None
        flow.enabled = True
