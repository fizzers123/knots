"""KN-014 API test world: a throwaway database per session and a throwaway git repository
of flows per test (the local ``FlowRepository``). Each test runs in one transaction that
is rolled back; requests run as ``app_rw`` under row level security, like in production.
The same file is in ``automations`` (test packages cannot import each other)."""

import json
import os
import secrets
import subprocess
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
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
from vibesoar_db.models import ActivityEntry, AssignmentGroup, AuditRecord, OutboxEvent, User
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.config.lint.active import use_lint
from vibesoar_policy.config.lint.compiler import compile_baseline as compile_lint_baseline

NOW = datetime(2026, 10, 30, 17, 0, tzinfo=UTC)
ROOT = Path(__file__).resolve().parents[4]


def make_principal(user_id: str, *roles: Role, groups: tuple[str, ...] = ()) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=Classification.CONFIDENTIAL,
    )


PRINCIPALS: dict[str, Principal] = {
    "admin1": make_principal("admin1", Role.PLATFORM_ADMIN),
    "admin2": make_principal("admin2", Role.PLATFORM_ADMIN),
    "admin3": make_principal("admin3", Role.PLATFORM_ADMIN),
    "pfrei": make_principal("pfrei", Role.SOC_LEAD, groups=("soc-l1",)),
    "mlead": make_principal("mlead", Role.SOC_LEAD, groups=("soc-l1",)),
    "lmeier": make_principal("lmeier", Role.ANALYST_L1, groups=("soc-l1",)),
    "aweber": make_principal("aweber", Role.AUDITOR),
}
ANALYST_AUTHOR = "lmeier"


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_kn014a_{secrets.token_hex(4)}"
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


async def _seed(s: AsyncSession) -> None:
    s.add_all(
        User(id=p.user_id, display_name=p.display_name, roles=[r.value for r in p.roles])
        for p in PRINCIPALS.values()
    )
    s.add(AssignmentGroup(id="soc-l1", name="SOC L1", capability=Capability.DETECTION))
    await s.flush()


@pytest.fixture
async def session(database_url: str) -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(sqlalchemy_url(database_url), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            db = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            try:
                await _seed(db)
                await db.execute(text("SET LOCAL ROLE app_rw"))
                yield db
            finally:
                await db.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


@dataclass
class Caller:
    principal: Principal = field(default_factory=lambda: PRINCIPALS["admin1"])
    now: datetime = NOW

    def use(self, name: str) -> None:
        self.principal = PRINCIPALS[name]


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
            ["git", "-C", str(self.path), *args],  # noqa: S607 the git of PATH
            capture_output=True,
            env=env,
            check=True,
        )
        return done.stdout.decode().strip()

    def write(self, flow_id: str, name: str, data: bytes) -> None:
        target = self.path / "flows" / flow_id / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def copy_flow(self, flow_id: str, *, scenarios: bool = True) -> None:
        """The flow's notebook and test, and (LV-012) its scenarios with their payloads."""
        for name in ("flow.ipynb", "test_flow.py"):
            self.write(flow_id, name, (ROOT / "flows" / flow_id / name).read_bytes())
        folder = ROOT / "flows" / flow_id / "scenarios"
        if scenarios and folder.is_dir():
            for path in sorted(folder.rglob("*")):
                if path.is_file():
                    self.write(flow_id, str(path.relative_to(folder.parent)), path.read_bytes())

    def commit(self, message: str, *, email: str = "admin1@privatbank.example") -> str:
        self.git("add", "-A", email=email)
        self.git("commit", "-q", "-m", message, email=email)
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    path = tmp_path / "repo"
    path.mkdir()
    repo = Repo(path)
    repo.git("init", "-q", "-b", "main")
    return repo


@pytest.fixture
def app(session: AsyncSession, caller: Caller, repo: Repo) -> FastAPI:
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


async def assert_one_record_each(session: AsyncSession, events: list[OutboxEvent]) -> None:
    """Run the real activity consumer and audit writer: one audit record per event, and no
    activity entry (flows and automation rules belong to no work item)."""
    await process_pending(session, limit=1000)
    await session.run_sync(lambda s: append_all(s))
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
        assert (event.event_type, entries, records) == (event.event_type, 0, 1)


def notebook_with(markdown: str, outputs: list[dict[str, object]]) -> bytes:
    """The Defender XDR flow with an extra markdown cell and outputs in a code cell."""
    data = json.loads((ROOT / "flows/defender-xdr/flow.ipynb").read_text())
    data["cells"].insert(1, {"cell_type": "markdown", "metadata": {}, "source": markdown})
    for cell in data["cells"]:
        if cell["cell_type"] == "code":
            cell["outputs"] = outputs
            break
    return json.dumps(data).encode()


@pytest.fixture(autouse=True)
def bank_lint_rules() -> Iterator[None]:
    """AN-074's ``lint`` version 1 (the shipped baseline), as the configuration runtime
    binds the PROD version: without a loaded version every content promotion is refused
    ``lint_config_unavailable`` (AN-071)."""
    with rules.using(BankRules()), use_lint(compile_lint_baseline()):
        yield
