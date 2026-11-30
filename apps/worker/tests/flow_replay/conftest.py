"""LY-020 worker test world: recorded shadow runs and reprocessing over Bronze.

Bronze is append-only even for tests (no ``TRUNCATE``), so every test gets a **fresh
database** (migrated to head, smoke seed, the flow people; dropped afterwards). The worker
writes as ``app_rw``; checks read as the owner in system scope. Times are near real time:
Bronze partitions, retention and the 7-day recorded window are relative to now.

The helpers are copied from the other flow test packages (test packages do not import
each other). Importing ``vibesoar_worker.flows`` registers the flow normalisers for every
source; the registry is reset right away, and tests that need flow normalisers install
them with their own runtime (fixture ``runtimes``).
"""

import json
import os
import secrets
import subprocess
import uuid
from collections.abc import AsyncIterator, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import psycopg
import pytest
from knots.notebook import sha256
from knots.repository import LocalGitRepository
from psycopg import sql
from pydantic import JsonValue
from sqlalchemy import event, func, select, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

import vibesoar_worker.flows  # noqa: F401 - registers the flow normalisers, reset below
from vibesoar_connector_sdk import ConnectorEvent
from vibesoar_contracts.content_tests import ShadowRunStatus
from vibesoar_contracts.enums import Role
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import apply_system_scope
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_layers.bronze import BronzeItem, BronzeWriter, hour_of
from vibesoar_layers.seals import seal_hour
from vibesoar_layers.settings import BronzeSettings
from vibesoar_worker.detection.store import signal_id
from vibesoar_worker.flows.normaliser import SyncRuntime
from vibesoar_worker.flows.store import VersionRef
from vibesoar_worker.signals import normalisers

normalisers.reset()

ROOT = Path(__file__).resolve().parents[4]
FLOWS = ROOT / "flows"
XDR = "defender-xdr"
ADMIN1 = "admin1@privatbank.example"
ON = BronzeSettings(enabled=True)
Sessions = async_sessionmaker[AsyncSession]


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


PROD_ELSEWHERE = "postgresql://vibesoar@prod-db.invalid:5432/vibesoar"


@pytest.fixture(autouse=True)
def prod_database_elsewhere(monkeypatch: pytest.MonkeyPatch) -> None:
    """The scenario-server guard (LR-8) never sees the test server as PROD."""
    monkeypatch.setenv("VIBESOAR_TEST_DATABASE_URL", _server_url())
    monkeypatch.setenv("VIBESOAR_DATABASE_URL", PROD_ELSEWHERE)


@pytest.fixture
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_ly020_{secrets.token_hex(4)}"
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
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def app_rw_engine(url: str) -> AsyncEngine:
    engine = async_engine(url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    return engine


def app_rw_sessions(url: str) -> Sessions:
    return async_sessionmaker(app_rw_engine(url), expire_on_commit=False)


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    engine = async_engine(database_url)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[Sessions]:
    makers = app_rw_sessions(database_url)
    yield makers
    await makers.kw["bind"].dispose()


@pytest.fixture
def runtimes() -> Iterator[list[SyncRuntime]]:
    made: list[SyncRuntime] = []
    yield made
    for runtime in made:
        runtime.close()
    normalisers.reset()


@dataclass
class Repo:
    path: Path

    def git(self, *args: str) -> str:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.path),
            "GIT_AUTHOR_NAME": "admin1",
            "GIT_AUTHOR_EMAIL": ADMIN1,
            "GIT_COMMITTER_NAME": "admin1",
            "GIT_COMMITTER_EMAIL": ADMIN1,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        done = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(self.path), *args],  # noqa: S607 - git from PATH in a test repository
            capture_output=True,
            env=env,
            check=True,
        )
        return done.stdout.decode().strip()

    @property
    def notebook(self) -> Path:
        return self.path / "flows" / XDR / "flow.ipynb"

    def copy_flow(self) -> None:
        for name in ("flow.ipynb", "test_flow.py"):
            target = self.path / "flows" / XDR / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((FLOWS / XDR / name).read_bytes())

    def touch_test(self, note: str) -> None:
        """A commit that changes only the test file (the notebook stays the same)."""
        test = self.path / "flows" / XDR / "test_flow.py"
        test.write_bytes(test.read_bytes() + f"\n# {note}\n".encode())

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def repository(self) -> LocalGitRepository:
        return LocalGitRepository(self.path)


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    path = tmp_path / "flows-repo"
    path.mkdir()
    repo = Repo(path)
    repo.git("init", "-q", "-b", "main")
    return repo


def _edit_cells(raw: bytes, old: str, new: str) -> bytes:
    data = json.loads(raw)
    hits = 0
    for cell in data["cells"]:
        source = "".join(cell["source"])
        if old in source:
            cell["source"] = source.replace(old, new)
            hits += 1
    assert hits == 1, "the edit applies to exactly one cell"
    return json.dumps(data, indent=1).encode()


def severity_bumped(raw: bytes) -> bytes:
    """A changed severity threshold: medium alerts become high (the sample's change)."""
    return _edit_cells(
        raw,
        '"severity": payload.severity,',
        '"severity": "high" if payload.severity == "medium" else payload.severity,',
    )


def medium_rejected(raw: bytes) -> bytes:
    """A broken version: its schema no longer accepts medium alerts (they are rejected
    with ``schema``), like a vendor's changed field."""
    return _edit_cells(
        raw,
        'severity: Literal["informational", "low", "medium", "high", "critical"]',
        'severity: Literal["informational", "low", "high", "critical"]',
    )


async def register(
    owner: Sessions,
    repo: Repo,
    commit: str,
    *,
    version: int,
    status: FlowVersionStatus,
    enabled: bool = True,
) -> VersionRef:
    """Register ``commit`` of the Defender XDR flow as ``version`` like sync, test, deploy
    and promote would (a sufficient report; PROD after a clean TEST run)."""
    repository = repo.repository()
    notebook = repository.read(commit, XDR, "flow.ipynb")
    test = repository.read(commit, XDR, "test_flow.py")
    at = datetime(2026, 10, 30, 12, tzinfo=UTC)
    promoted = status is FlowVersionStatus.IN_PROD
    async with owner() as session, session.begin():
        if await session.get(db.Flow, XDR) is None:
            session.add(
                db.Flow(
                    id=XDR,
                    name=XDR,
                    stage=FlowStage.NORMALISE,
                    source_id=XDR,
                    repository_path=f"flows/{XDR}/",
                    enabled=False,
                )
            )
            await session.flush()
        deployed = status in (FlowVersionStatus.IN_TEST, FlowVersionStatus.IN_PROD)
        session.add(
            db.FlowVersion(
                flow_id=XDR,
                version=version,
                commit_sha=commit,
                branch="main",
                notebook_sha256=sha256(notebook),
                test_sha256=sha256(test),
                author_id="admin1",
                committed_at=at,
                test_passed=True,
                tests_run=3,
                tests_failed=0,
                coverage_percent=Decimal(100),
                test_ran_at=at,
                environment=FlowEnvironment.TEST if deployed else FlowEnvironment.NONE,
                deployed_by="admin1" if deployed else None,
                deployed_at=at if deployed else None,
                status=FlowVersionStatus.IN_TEST if promoted else status,
            )
        )
        if promoted:
            await session.flush()
            session.add(
                db.FlowRun(
                    flow_id=XDR,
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
                .where(db.FlowVersion.flow_id == XDR, db.FlowVersion.version == version)
                .values(
                    status=FlowVersionStatus.IN_PROD,
                    environment=FlowEnvironment.PROD,
                    promoted_by="admin2",
                    promoted_at=at,
                )
            )
        flow = await session.get(db.Flow, XDR)
        assert flow is not None
        flow.enabled = enabled
    return VersionRef(
        flow_id=XDR,
        version=version,
        commit_sha=commit,
        notebook_sha256=sha256(notebook),
        test_sha256=sha256(test),
        stage=FlowStage.NORMALISE,
        source_id=XDR,
        status=status,
    )


async def retire(owner: Sessions, version: int) -> None:
    async with owner() as session, session.begin():
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.flow_id == XDR, db.FlowVersion.version == version)
            .values(status=FlowVersionStatus.RETIRED, environment=FlowEnvironment.NONE)
        )


def now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def xdr_event(key: str, observed: datetime, *, severity: str = "high") -> ConnectorEvent:
    """A Defender XDR alert of the demo (fictional host and domain)."""
    payload: dict[str, JsonValue] = {
        "id": f"da-{key}",
        "title": "Credential stealer activity detected",
        "severity": severity,
        "category": "CredentialAccess",
        "firstActivityDateTime": observed.isoformat(),
        "mitreTechniques": ["T1555.003"],
        "evidence": [
            {
                "@odata.type": "#microsoft.graph.security.deviceEvidence",
                "deviceDnsName": "laptop-zh-0412.corp.privatbank.example",
            }
        ],
    }
    return ConnectorEvent(
        id=f"x-{key}", kind="alert", occurred_at=observed, payload=payload, entity_ids=[]
    )


async def write_bronze(
    sessions: Sessions,
    events: Sequence[ConnectorEvent],
    received_at: datetime,
    *,
    outcome: BronzeOutcome = BronzeOutcome.EMITTED,
    flow_version: int = 1,
) -> None:
    """One committed batch in Bronze, as the intake writes it (system scope, ``app_rw``)."""
    items = [
        BronzeItem(
            id=signal_id(XDR, e.id),
            source_id=XDR,
            event_kind=e.kind,
            occurred_at=e.occurred_at,
            received_at=received_at,
            outcome=outcome,
            step=BronzeStep.FLOW,
            transport_id=e.id,
            payload=e.payload,
            entity_ids=tuple(e.entity_ids),
            reason="schema" if outcome is BronzeOutcome.REJECTED else None,
            flow_id=XDR,
            flow_version=flow_version,
        )
        for e in events
    ]
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        await BronzeWriter(ON).write(session, items)


async def seal(sessions: Sessions, at: datetime) -> None:
    async with sessions() as session, session.begin():
        await apply_system_scope(session)
        await seal_hour(session, XDR, hour_of(at))


async def tamper(owner: Sessions, transport_id: str) -> None:
    """Change one Bronze payload behind the triggers, as a superuser could: same
    length, another hash."""
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL session_replication_role = replica"))
        await session.execute(
            text(
                "UPDATE bronze_events SET payload = replace(payload, 'Credential', 'Fabricated') "
                "WHERE transport_id = :t"
            ),
            {"t": transport_id},
        )


async def outbox(owner: Sessions, event_type: str) -> list[dict[str, object]]:
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        await apply_system_scope(session)
        rows = await session.scalars(
            select(db.OutboxEvent.payload)
            .where(db.OutboxEvent.event_type == event_type)
            .order_by(db.OutboxEvent.id)
        )
        return [dict(r) for r in rows]


PROD_TABLES = (
    db.Signal,
    db.SignalFlowOrigin,
    db.Entity,
    db.Ticket,
    db.FlowRun,
    db.BronzeEvent,
    db.ActivityEntry,
)


async def prod_rows(owner: Sessions) -> dict[str, int]:
    """Row counts of what PROD writes: a replay never adds to any of them."""
    counts: dict[str, int] = {}
    async with owner() as session, session.begin():
        await session.execute(text("SET LOCAL ROLE app_rw"))
        await apply_system_scope(session)
        for table in PROD_TABLES:
            found = await session.scalar(select(func.count()).select_from(table))
            counts[table.__tablename__] = int(found or 0)
    return counts


async def recorded_run(
    owner: Sessions,
    candidate: VersionRef,
    *,
    prod_version: int,
    window: tuple[datetime, datetime],
    started_at: datetime,
    batches: int = 3,
) -> uuid.UUID:
    """A recorded shadow run as ``startFlowShadowRun`` inserts it."""
    row = db.ShadowRun(
        id=uuid.uuid4(),
        flow_id=XDR,
        candidate_version=candidate.version,
        candidate_commit_sha=candidate.commit_sha,
        prod_version=prod_version,
        status=ShadowRunStatus.RUNNING,
        started_at=started_at,
        started_by="admin2",
        batches_planned=batches,
        batches=0,
        same=0,
        changed=0,
        new=0,
        missing=0,
        changed_fields=[],
        recorded=True,
        window_from=window[0],
        window_to=window[1],
    )
    async with owner() as session, session.begin():
        session.add(row)
    return row.id


async def shadow_row(owner: Sessions, run_id: uuid.UUID) -> db.ShadowRun:
    async with owner() as session, session.begin():
        row = await session.get(db.ShadowRun, run_id)
        assert row is not None
        return row


def hours_ago(hours: float, base: datetime | None = None) -> datetime:
    return (base or now()) - timedelta(hours=hours)
