"""CF-022 API test world: a throwaway database per session and a throwaway git repository
of configuration per test. Each test runs in one transaction that is rolled back;
requests run as ``app_rw`` under row level security, like in production. The baseline is
version 1 in PROD (``ensure_baseline``).

People (fictional, ids and roles only; ``users`` holds what validated tokens wrote, C12):

- ``admin1``, ``admin2``: platform admins (and ``employee``: admin1 raised ``SVC-REQ-50001``);
- ``aweber``: an auditor;
- ``sbrunner``: an ``approver`` of the owner team ``ciso-office``;
- ``approver2``: an ``approver`` outside it;
- ``pfrei``: a SOC lead in ``soc-l1``;
- ``lmeier``: an L1 analyst in ``soc-l1`` (pfrei's team), ``confidential`` clearance;
- ``avogel``: an L1 analyst in ``soc-l2`` (another team);
- ``droth``: an employee (portal only).

Work items: ``SVC-REQ-50001`` (a service request; a deploy names none, BD-001), three
firewall tickets of Network Security (internal, confidential, ``cid``), an access request
of IAM and an incident of SOC L1. Titles are fixed words the tests look for in answers
(they must never appear).
"""

import os
import secrets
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
from sqlalchemy import func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.access_simulation.settings import (
    AccessSimulationSettings,
    get_simulation_settings,
)
from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.config.activation import ensure_baseline
from vibesoar_api.config.settings import ConfigApiSettings, get_config_settings
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_audit.writer import append_all
from vibesoar_contracts.enums import Capability, Classification, Priority, Role, TicketType
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import AssignmentGroup, AuditRecord, OutboxEvent, Ticket, User
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.config.compiler import baseline_documents

NOW = datetime(2026, 11, 10, 9, 0, tzinfo=UTC)
OWNER_GROUP = "ciso-office"
SERVICE_REQUEST = "SVC-REQ-50001"
JUSTIFICATION = "Access rules change for the simulation tests, bank change CHG-50001."
FW_INTERNAL = "FW-REQ-60001"
FW_CONFIDENTIAL = "FW-REQ-60002"
FW_CID = "FW-CHG-60003"
ACCESS_REQUEST = "ACC-REQ-60004"
INCIDENT = "SEC-INC-60005"
TITLE = "Zebra Quokka Marmot"
"""Every work item's title: a simulation answer must never contain it."""
GP_009 = (
    "    readByTicketType: # widens ticket.read (and so ticket.watch) for these types only\n"
    "      firewall_request: global # GP-009, decision of the user 2026-11-01\n"
    "      firewall_change: global\n"
    "      rule_recertification: global\n"
)
"""GP-009's lines in the baseline ``roles.yaml``."""


@dataclass(frozen=True)
class Person:
    principal: Principal
    eligible: tuple[Role, ...]
    groups: tuple[str, ...]
    clearance: Classification


def _person(
    user_id: str,
    roles: tuple[Role, ...],
    *,
    groups: tuple[str, ...] = (),
    clearance: Classification = Classification.INTERNAL,
) -> Person:
    principal = Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=clearance,
    )
    return Person(principal, roles, groups, clearance)


C = Classification.CONFIDENTIAL
PEOPLE: dict[str, Person] = {
    "admin1": _person("admin1", (Role.PLATFORM_ADMIN, Role.EMPLOYEE)),
    "admin2": _person("admin2", (Role.PLATFORM_ADMIN, Role.EMPLOYEE)),
    "aweber": _person("aweber", (Role.AUDITOR,), clearance=C),
    "sbrunner": _person("sbrunner", (Role.APPROVER,), groups=(OWNER_GROUP,), clearance=C),
    "approver2": _person("approver2", (Role.APPROVER,), clearance=C),
    "pfrei": _person("pfrei", (Role.SOC_LEAD,), groups=("soc-l1",), clearance=C),
    "lmeier": _person("lmeier", (Role.ANALYST_L1,), groups=("soc-l1",), clearance=C),
    "avogel": _person("avogel", (Role.ANALYST_L1,), groups=("soc-l2",), clearance=C),
    "droth": _person("droth", (Role.EMPLOYEE,)),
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
    yield from scratch_database("cf022")


def _ticket(
    ticket_id: str,
    ticket_type: TicketType,
    *,
    state: str,
    group: str,
    classification: Classification = Classification.INTERNAL,
    requester: str = "droth",
) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=ticket_type,
        title=TITLE,
        state=state,
        priority=Priority.LOW,
        classification=classification,
        assignment_group_id=group,
        requester_id=requester,
        created_by=requester,
        created_at=NOW - timedelta(days=2),
    )


async def seed(s: AsyncSession) -> None:
    s.add_all(
        User(
            id=p.principal.user_id,
            display_name=p.principal.display_name,
            roles=sorted(r.value for r in p.eligible),
            group_ids=list(p.groups),
            clearance=p.clearance,
        )
        for p in PEOPLE.values()
    )
    s.add_all(
        [
            AssignmentGroup(id="soc-l1", name="SOC L1", capability=Capability.DETECTION),
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(
                id="network-security", name="Network", capability=Capability.FIREWALL_POLICY
            ),
            AssignmentGroup(id="iam", name="IAM", capability=Capability.IDENTITY),
            AssignmentGroup(id="service-desk", name="Desk", capability=Capability.TICKETING),
        ]
    )
    await s.flush()
    fw, chg = TicketType.FIREWALL_REQUEST, TicketType.FIREWALL_CHANGE
    s.add_all(
        [
            _ticket(
                SERVICE_REQUEST,
                TicketType.SERVICE_REQUEST,
                state="open",
                group="service-desk",
                requester="admin1",
            ),
            _ticket(FW_INTERNAL, fw, state="waiting_for_approval", group="network-security"),
            _ticket(FW_CONFIDENTIAL, fw, state="open", group="network-security", classification=C),
            _ticket(
                FW_CID,
                chg,
                state="open",
                group="network-security",
                classification=Classification.CID,
            ),
            _ticket(ACCESS_REQUEST, TicketType.ACCESS_REQUEST, state="open", group="iam"),
            _ticket(INCIDENT, TicketType.INCIDENT, state="new", group="soc-l1"),
        ]
    )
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
                await seed(db)
                await db.execute(text("SET LOCAL ROLE app_rw"))
                await ensure_baseline(db, NOW - timedelta(days=30))
                yield db
            finally:
                await db.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


@dataclass
class Caller:
    principal: Principal = field(default_factory=lambda: PEOPLE["admin1"].principal)
    now: datetime = NOW

    def use(self, name: str) -> None:
        self.principal = PEOPLE[name].principal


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
            ["git", "-C", str(self.path), *args],  # noqa: S607 - git from PATH
            capture_output=True,
            env=env,
            check=True,
        )
        return done.stdout.decode().strip()

    def without_gp_009(self) -> None:
        """``config/rbac/`` = the shipped baseline without GP-009 (no access suite)."""
        for name, data in baseline_documents().items():
            body = data.decode()
            if name == "roles":
                assert GP_009 in body
                body = body.replace(GP_009, "", 1)
            target = self.path / f"config/rbac/{name}.yaml"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body)

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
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
    application.dependency_overrides[get_config_settings] = lambda: ConfigApiSettings(
        owner_group=OWNER_GROUP, baseline_on_start=False
    )
    application.dependency_overrides[get_simulation_settings] = lambda: AccessSimulationSettings(
        per_minute=120
    )
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


async def simulated_events(session: AsyncSession) -> list[OutboxEvent]:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        return list(
            await session.scalars(
                select(OutboxEvent)
                .where(OutboxEvent.event_type == "access.simulated")
                .order_by(OutboxEvent.id)
            )
        )
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def audit_records(session: AsyncSession, event: OutboxEvent) -> int:
    """Run the real activity consumer and audit writer; the audit records of ``event``."""
    await process_pending(session, limit=1000)
    await session.run_sync(lambda s: append_all(s))
    found = await session.scalar(
        select(func.count())
        .select_from(AuditRecord)
        .where(AuditRecord.details["eventId"].astext == str(event.event_id))
    )
    return int(found or 0)
