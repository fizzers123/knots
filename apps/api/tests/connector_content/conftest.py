"""CN-020 API test world: a throwaway database per session and a throwaway git repository
of connector definitions per test (the local ``ContentRepository``). Each test runs in
one transaction that is rolled back; requests run as ``app_rw``, like in production. The
shipped baseline of three definitions is activated as version 1 (``ensure_baseline``),
as the first start of the API does, and committed unchanged to the repository, as the
demo reset does.

People (fictional, ids and roles only):

- ``admin1``, ``admin2``, ``admin3``: platform admins;
- ``sbrunner``: an ``approver`` of the owner team ``ciso-office``;
- ``approver2``: an ``approver`` outside the owner team;
- ``pfrei``, ``pkeller``: SOC leads; ``lmeier``: an L1 analyst; ``aweber``: an auditor.

No work item: a deploy and a promotion carry a justification, plain text (BD-001). The
world has no ``SVC-REQ`` at all, so nothing in the life cycle can read one.
"""

import os
import secrets
import shutil
import subprocess
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import Select, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.connector_content.activation import ensure_baseline
from vibesoar_api.connector_content.settings import (
    ConnectorContentSettings,
    get_connector_settings,
)
from vibesoar_api.content_lint import rules
from vibesoar_api.content_lint_bank import BankRules
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_audit.writer import append_all
from vibesoar_contracts.enums import Capability, Classification, Role
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActivityEntry,
    AssignmentGroup,
    AuditRecord,
    OutboxEvent,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.config.lint.active import use_lint
from vibesoar_policy.config.lint.compiler import compile_baseline as compile_lint_baseline

NOW = datetime(2026, 11, 10, 9, 0, tzinfo=UTC)
ROOT = Path(__file__).resolve().parents[4]
SHIPPED = ROOT / "connectors"
BASELINE = ("defender-xdr", "defender-endpoint", "defender-office")
OWNER_GROUP = "ciso-office"
JUSTIFICATION = "Defender connector change for the API tests, bank change CHG-60001."
PROMOTION = "Diff, tests, scenarios and shadow reviewed with the CISO office."


def _principal(user_id: str, roles: tuple[Role, ...], groups: tuple[str, ...] = ()) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset((*roles, Role.EMPLOYEE)),
        group_ids=frozenset(groups),
        max_classification=Classification.CONFIDENTIAL,
    )


A = (Role.PLATFORM_ADMIN,)
PEOPLE: dict[str, Principal] = {
    "admin1": _principal("admin1", A),
    "admin2": _principal("admin2", A),
    "admin3": _principal("admin3", A),
    "sbrunner": _principal("sbrunner", (Role.APPROVER,), (OWNER_GROUP,)),
    "approver2": _principal("approver2", (Role.APPROVER,)),
    "pfrei": _principal("pfrei", (Role.SOC_LEAD,), ("soc-l1",)),
    "pkeller": _principal("pkeller", (Role.SOC_LEAD,), ("soc-l1",)),
    "lmeier": _principal("lmeier", (Role.ANALYST_L1,), ("soc-l1",)),
    "aweber": _principal("aweber", (Role.AUDITOR,)),
}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def scratch_database(prefix: str) -> Iterator[str]:
    """A migrated scratch database on the test server, dropped afterwards."""
    server = _server_url()
    name = f"vibesoar_test_{prefix}_{secrets.token_hex(4)}"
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


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    yield from scratch_database("cn020")


@pytest.fixture(scope="session")
def baseline_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Three shipped definitions: a source (XDR), actions with native dry runs (MDE) and
    a connector with a source (MDO)."""
    root = tmp_path_factory.mktemp("baseline")
    for connector_id in BASELINE:
        shutil.copytree(SHIPPED / connector_id, root / connector_id)
    return root


async def seed(s: AsyncSession) -> None:
    s.add_all(
        User(
            id=p.user_id,
            display_name=p.display_name,
            roles=sorted(r.value for r in p.roles),
            group_ids=sorted(p.group_ids),
        )
        for p in PEOPLE.values()
    )
    s.add_all(
        [
            AssignmentGroup(id="soc-l1", name="SOC L1", capability=Capability.DETECTION),
            AssignmentGroup(
                id="service-desk", name="Service Desk", capability=Capability.TICKETING
            ),
        ]
    )
    await s.flush()


@pytest.fixture
async def session(database_url: str, baseline_dir: Path) -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(sqlalchemy_url(database_url), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            db = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            try:
                await seed(db)
                await db.execute(text("SET LOCAL ROLE app_rw"))
                await ensure_baseline(db, NOW - timedelta(days=30), baseline_dir)
                yield db
            finally:
                await db.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


@dataclass
class Caller:
    principal: Principal = field(default_factory=lambda: PEOPLE["admin1"])
    now: datetime = NOW

    def use(self, name: str) -> None:
        self.principal = PEOPLE[name]

    def later(self, **delta: float) -> None:
        self.now = self.now + timedelta(**delta)


@pytest.fixture
def caller() -> Caller:
    return Caller()


@dataclass
class Repo:
    path: Path

    def git(self, *args: str, email: str = "admin1@privatbank.example") -> str:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.path),
            "GIT_AUTHOR_NAME": "author",
            "GIT_AUTHOR_EMAIL": email,
            "GIT_COMMITTER_NAME": "author",
            "GIT_COMMITTER_EMAIL": email,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        done = subprocess.run(  # noqa: S603 - fixed argv
            ["git", "-C", str(self.path), *args],  # noqa: S607 - git from the test runner's PATH
            capture_output=True,
            env=env,
            check=True,
        )
        return done.stdout.decode().strip()

    def write(self, path: str, data: bytes) -> None:
        target = self.path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def remove(self, path: str) -> None:
        (self.path / path).unlink()

    def edit(self, connector_id: str, old: str, new: str) -> None:
        target = self.path / "connectors" / connector_id / "connector.yaml"
        before = target.read_text()
        assert old in before, (connector_id, old)
        target.write_text(before.replace(old, new, 1))

    def commit(self, message: str, *, email: str = "admin1@privatbank.example") -> str:
        self.git("add", "-A", email=email)
        self.git("commit", "-q", "--allow-empty", "-m", message, email=email)
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path, baseline_dir: Path) -> Repo:
    """The demo reset's state: the shipped baseline committed unchanged by admin1."""
    path = tmp_path / "repo"
    path.mkdir()
    repo = Repo(path)
    repo.git("init", "-q", "-b", "main")
    shutil.copytree(baseline_dir, path / "connectors")
    repo.commit("connectors: the shipped baseline")
    return repo


@pytest.fixture
def settings(baseline_dir: Path) -> ConnectorContentSettings:
    return ConnectorContentSettings(
        owner_group=OWNER_GROUP, baseline_dir=baseline_dir, baseline_on_start=False
    )


@pytest.fixture
def app(
    session: AsyncSession, caller: Caller, repo: Repo, settings: ConnectorContentSettings
) -> FastAPI:
    application = create_app()

    async def per_request() -> AsyncIterator[AsyncSession]:
        savepoint = await session.begin_nested()
        try:
            yield session
        except BaseException:
            if savepoint.is_active:
                await savepoint.rollback()
            raise
        if savepoint.is_active:
            await savepoint.commit()

    application.dependency_overrides[get_session] = per_request
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(
        repository=repo.path
    )
    application.dependency_overrides[get_connector_settings] = lambda: settings
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


async def _system[T](session: AsyncSession, statement: Select[T]) -> list[T]:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        return list(await session.scalars(statement))
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def outbox_count(session: AsyncSession) -> int:
    [count] = await _system(session, select(func.count()).select_from(OutboxEvent))
    return int(count)


async def outbox_since(session: AsyncSession, count: int) -> list[OutboxEvent]:
    return await _system(session, select(OutboxEvent).order_by(OutboxEvent.id).offset(count))


async def records_and_notes(
    session: AsyncSession, events: list[OutboxEvent]
) -> list[tuple[str, int, int]]:
    """Run the real activity consumer and audit writer; per event its type, the activity
    entries and the audit records it produced."""
    await process_pending(session, limit=1000)
    await session.run_sync(lambda s: append_all(s))
    found: list[tuple[str, int, int]] = []
    for event in events:
        entries = await session.scalar(
            select(func.count())
            .select_from(ActivityEntry)
            .where(ActivityEntry.event_ref == str(event.event_id))
        )
        records = await session.scalar(
            select(func.count())
            .select_from(AuditRecord)
            .where(AuditRecord.details["eventId"].astext == str(event.event_id))
        )
        found.append((event.event_type, int(entries or 0), int(records or 0)))
    return found


@pytest.fixture(autouse=True)
def bank_lint_rules() -> Iterator[None]:
    """AN-074's ``lint`` version 1 (the shipped baseline), as the configuration runtime
    binds the PROD version: without a loaded version every content promotion is refused
    ``lint_config_unavailable`` (AN-071)."""
    with rules.using(BankRules()), use_lint(compile_lint_baseline()):
        yield
