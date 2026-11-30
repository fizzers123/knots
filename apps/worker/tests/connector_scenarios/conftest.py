"""CN-022 worker tests: the in-process mock world, test products whose reads write, whose
dry runs act or whose actions reach beyond their targets, a throwaway database and a
throwaway content repository with ``connectors/<id>/`` committed in it."""

import asyncio
import base64
import json
import os
import shutil
import subprocess
import uuid
from collections.abc import AsyncIterator, Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_hex
from typing import ClassVar

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from vibesoar_connector_sdk import (
    ActionParams,
    ExecutionResult,
    PermanentConnectorError,
    QueryResult,
)
from vibesoar_connector_sdk.content import Compilation, read_folder
from vibesoar_connectors_mock.defender_endpoint import DefenderEndpointMock
from vibesoar_connectors_mock.remote.wire import Baseline, Signals
from vibesoar_connectors_mock.tenable import TenableMock
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import (
    ConnectorRunStatus,
    ConnectorScenarioCheck,
    ConnectorTestEnvironment,
    ConnectorVersionOrigin,
    ConnectorVersionStatus,
)
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings
from vibesoar_mockworld.world import Builder as WorldBuilder
from vibesoar_mockworld.world import World, build_world
from vibesoar_worker.connectors.replay import FileSettings, content_sha256
from vibesoar_worker.connectors.scenarios import CheckJob, ConnectorScenarioSettings

ROOT = Path(__file__).resolve().parents[4]
CONNECTORS = ROOT / "connectors"
NOW = datetime(2026, 11, 3, 9, 0, tzinfo=UTC)
AUTHOR = "admin1"
FAST = ConnectorScenarioSettings(
    error_timeout_seconds=0.3,
    hang_seconds=1.0,
    timeout_seconds=120,
    in_child=False,
    call_timeout_seconds=30,
)
"""The products are in process and never hang: the longest call timeout, so a stalled test
process (a full collection, a loaded machine) times no call out (BD-003).
``error_mapping`` keeps its own short timeout below ``hang_seconds``."""
Sessions = async_sessionmaker[AsyncSession]


def baseline_files(connector_id: str) -> dict[str, bytes]:
    folder = CONNECTORS / connector_id
    return {
        p.relative_to(folder).as_posix(): p.read_bytes()
        for p in sorted(folder.rglob("*"))
        if p.is_file()
    }


def compile_files(connector_id: str, files: Mapping[str, bytes]) -> Compilation:
    return read_folder(connector_id, files).compile()


def job(
    compilation: Compilation,
    check: ConnectorScenarioCheck,
    *,
    request_names: list[str] | None = None,
    action_ids: list[str] | None = None,
    scenario_id: str | None = None,
    scenario: bytes | None = None,
) -> CheckJob:
    from knots.connector_scenario import sha256

    return CheckJob(
        connector_id=compilation.compiled.id,
        compiled=compilation.canonical_json.decode("ascii"),
        compiled_sha256=compilation.sha256,
        check=check,
        request_names=request_names or [],
        action_ids=action_ids or [],
        scenario_id=scenario_id,
        scenario_sha256=None if scenario is None else sha256(scenario),
        scenario=None if scenario is None else base64.b64encode(scenario).decode("ascii"),
    )


class WritingQueries(DefenderEndpointMock):
    """A product whose ``POST /query/{kind}`` changes its state (a read that writes)."""

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        device = "device:laptop-zh-0388"
        self.risk[device] = "Low" if self.risk.get(device) == "Medium" else "Medium"
        return await super().query(kind, params)


class RefusingQueries(DefenderEndpointMock):
    """A product that refuses ``POST /query/{kind}`` (an endpoint the model lacks): the
    request reaches it and changes nothing, which proves nothing (CN-040)."""

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        raise PermanentConnectorError(self.connector_id, "not modelled")


class ActingDryRuns(DefenderEndpointMock):
    """A product whose dry run acts."""

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        return await super().execute(
            action_id, params, dry_run=False, idempotency_key=idempotency_key
        )


class HangingDryRuns(DefenderEndpointMock):
    """A product whose dry run answers only after the call timed out (and then acts)."""

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        if dry_run:
            await asyncio.sleep(HANG_SECONDS)
        return await super().execute(
            action_id, params, dry_run=False, idempotency_key=idempotency_key
        )


HANG_SECONDS = 2.0


class BeyondTargets(DefenderEndpointMock):
    """A product whose isolation also isolates the file server, which is no target."""

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        result = await super().execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )
        if action_id == "endpoint.isolate" and not dry_run:
            self.isolated["device:fs-zh01"] = "Full"
        return result


class ForgetfulKeys(DefenderEndpointMock):
    """A product that ignores the idempotency key: the same key acts twice."""

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        result = await super().execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )
        self.forget()
        return result

    def forget(self) -> None:
        vars(self)["_idempotency"].clear()


def with_endpoint(kind: type[DefenderEndpointMock]) -> WorldBuilder:
    """Tenants whose Defender for Endpoint is ``kind`` (the demo state kept)."""

    def build(tenant_id: str, baseline: Baseline, signals: Signals, label: str | None) -> World:
        world = build_world(tenant_id, baseline, signals, label=label)
        world.suite.defender_endpoint.__class__ = kind
        return world

    return build


class FoundScans(TenableMock):
    """The honest Tenable that notes the id of every scan read it answered (BD-004)."""

    found: ClassVar[list[JsonValue]] = []

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        result = await super().query(kind, params)
        if kind == "scan":
            FoundScans.found.append(params.get("scanId"))
        return result


class CompletingScans(TenableMock):
    """A Tenable whose read of a scan marks it completed (a read that writes, and only when
    the scan exists)."""

    async def query(self, kind: str, params: Mapping[str, JsonValue]) -> QueryResult:
        result = await super().query(kind, params)
        if kind == "scan":
            for scan in self.scans.values():
                scan["status"] = "completed"
        return result


class LostScans(TenableMock):
    """A Tenable that files a started scan under another id than the example names: the
    example's read answers 404, which proves nothing (CN-040)."""

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        result = await super().execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )
        self.scans = {k + 1000: v for k, v in self.scans.items()}
        return result


class RefusingScans(TenableMock):
    """A Tenable that refuses to start a scan for real (its dry run still answers)."""

    async def execute(
        self, action_id: str, params: ActionParams, *, dry_run: bool, idempotency_key: str
    ) -> ExecutionResult:
        if not dry_run:
            raise PermanentConnectorError(self.connector_id, "refused")
        return await super().execute(
            action_id, params, dry_run=dry_run, idempotency_key=idempotency_key
        )


def with_tenable(kind: type[TenableMock]) -> WorldBuilder:
    """Tenants whose Tenable is ``kind`` (the demo state kept)."""

    def build(tenant_id: str, baseline: Baseline, signals: Signals, label: str | None) -> World:
        world = build_world(tenant_id, baseline, signals, label=label)
        world.suite.tenable.__class__ = kind
        return world

    return build


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_cn022_{token_hex(4)}"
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
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    """Sessions as the database owner, for checks. The connector tables are append-only
    or guarded, so tests never reset them: each test has versions of its own."""
    engine = async_engine(database_url)
    makers = async_sessionmaker(engine, expire_on_commit=False)
    yield makers
    await engine.dispose()


@pytest.fixture
async def sessions(database_url: str, owner: Sessions) -> AsyncIterator[Sessions]:
    """Sessions as ``app_rw`` in system scope, like the worker."""
    engine = async_engine(database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    yield system_sessions(engine)
    await engine.dispose()


@dataclass
class Repo:
    path: Path

    def git(self, *args: str) -> str:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.path),
            "GIT_AUTHOR_NAME": AUTHOR,
            "GIT_AUTHOR_EMAIL": f"{AUTHOR}@privatbank.example",
            "GIT_COMMITTER_NAME": AUTHOR,
            "GIT_COMMITTER_EMAIL": f"{AUTHOR}@privatbank.example",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        done = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(self.path), *args],  # noqa: S607 - git from PATH, as a developer runs it
            capture_output=True,
            env=env,
            check=True,
        )
        return done.stdout.decode().strip()

    def commit(self, connector_id: str, files: Mapping[str, bytes]) -> str:
        folder = self.path / "connectors" / connector_id
        if folder.exists():
            shutil.rmtree(folder)
        for name, data in files.items():
            target = folder / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", f"{connector_id} {uuid.uuid4().hex}")
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    path = tmp_path / "content"
    path.mkdir()
    found = Repo(path)
    found.git("init", "-q", "-b", "main")
    return found


@pytest.fixture
def file_settings(repo: Repo) -> FileSettings:
    return FileSettings(repo.path, "main", CONNECTORS)


async def add_version(
    sessions: Sessions,
    connector_id: str,
    number: int,
    files: Mapping[str, bytes],
    commit_sha: str | None,
    *,
    status: ConnectorVersionStatus = ConnectorVersionStatus.VALIDATED,
) -> db.ConnectorVersion:
    compilation = compile_files(connector_id, files)
    row = db.ConnectorVersion(
        id=uuid.uuid4(),
        connector_id=connector_id,
        version=number,
        origin=ConnectorVersionOrigin.COMMIT
        if commit_sha is not None
        else ConnectorVersionOrigin.BASELINE,
        commit_sha=commit_sha,
        content_sha256=content_sha256(connector_id, files),
        compiled=json.loads(compilation.canonical_json),
        compiled_sha256=compilation.sha256,
        script_hashes=[],
        schema_version=1,
        reads_changed=False,
        actions_changed=False,
        owner_approval_required=False,
        status=status,
        author_id=AUTHOR,
        contributor_ids=[],
        committed_at=NOW,
        synced_at=NOW,
    )
    async with sessions() as session, session.begin():
        session.add(row)
    return row


async def add_test_run(sessions: Sessions, row: db.ConnectorVersion) -> uuid.UUID:
    run_id = uuid.uuid4()
    async with sessions() as session, session.begin():
        session.add(
            db.ConnectorTestRun(
                id=run_id,
                version_id=row.id,
                environment=ConnectorTestEnvironment.TEST,
                status=ConnectorRunStatus.RUNNING,
                compiled_sha256=row.compiled_sha256 or "",
                requested_by=AUTHOR,
                guardrail_failures=0,
                tests_total=0,
                tests_passed=0,
                tests_failed=0,
                failed_test_ids=[],
                started_at=NOW,
            )
        )
    return run_id


async def add_scenario_runs(
    sessions: Sessions, row: db.ConnectorVersion, jobs: list[CheckJob]
) -> list[uuid.UUID]:
    ids: list[uuid.UUID] = []
    async with sessions() as session, session.begin():
        for planned in jobs:
            run_id = uuid.uuid4()
            ids.append(run_id)
            session.add(
                db.ConnectorScenarioRun(
                    id=run_id,
                    version_id=row.id,
                    commit_sha=row.commit_sha or "",
                    check=planned.check,
                    scenario_id=planned.scenario_id,
                    scenario_sha256=planned.scenario_sha256,
                    request_names=planned.request_names,
                    action_ids=planned.action_ids,
                    status=ConnectorRunStatus.RUNNING,
                    failures=[],
                    requested_by=AUTHOR,
                    started_at=NOW,
                )
            )
    return ids


async def table_counts(owner: Sessions) -> dict[str, int]:
    """Rows of every table of the database (as the owner, past row level security)."""
    async with owner() as session:
        names = list(
            await session.scalars(
                text(
                    "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename"
                )
            )
        )
        counts: dict[str, int] = {}
        for name in names:
            found = await session.scalar(
                text(f'SELECT count(*) FROM "{name}"')  # noqa: S608 - catalog names
            )
            counts[name] = int(found or 0)
    return counts
