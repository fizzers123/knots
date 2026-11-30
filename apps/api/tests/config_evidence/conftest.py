"""CF-024 API test world (the CF-020 world, copied: test packages cannot import each
other): a throwaway database per session and a throwaway git repository of configuration
per test (the local ``ContentRepository``). Each test runs in one
transaction that is rolled back; requests run as ``app_rw`` under row level security,
like in production. The baseline is activated as version 1 (``ensure_baseline``), as the
first start of the API does.

People (fictional, ids and roles only):

- ``admin1``, ``admin2``, ``admin3``: platform admins (and ``employee``, always active);
- ``admin4``: a platform admin who is also eligible for ``analyst_l1`` and is in the IdP
  group ``insider-risk``: a gainer of the demo change v2 (C14);
- ``sbrunner``: an ``approver`` of the owner team ``ciso-office`` who gains nothing;
- ``owner2``: an ``approver`` of ``ciso-office`` who is also in ``insider-risk`` (gains);
- ``approver2``: an ``approver`` outside the owner team;
- ``pfrei``: a SOC lead in ``soc-l1`` and ``insider-risk`` (gains ``need-to-know:hr``);
- ``lmeier``: an L1 analyst; ``aweber``: an auditor.

Service requests ``SVC-REQ-50001`` to ``SVC-REQ-50003``: ordinary work items, never named
by the life cycle (BD-001: a deploy and a promotion carry a justification); their title is
one more marker.

Work items whose values must never reach the evidence: ``FW-REQ-31402`` (a firewall
request of the finance team, which every SOC analyst reads under GP-009) and
``SEC-INC-48213`` (``cid``). Their titles and descriptions are the markers
``RECORD_MARKERS``.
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
from sqlalchemy import Select, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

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
from vibesoar_db.models import (
    ActivityEntry,
    AssignmentGroup,
    AuditRecord,
    OutboxEvent,
    Ticket,
    User,
)
from vibesoar_db.outbox import ACTOR_SETTING
from vibesoar_db.rls import end_kept_scope
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.config.compiler import baseline_documents

NOW = datetime(2026, 11, 10, 9, 0, tzinfo=UTC)
ROOT = Path(__file__).resolve().parents[4]
SUITES = ROOT / "packages/policy/tests/config_suites"
OWNER_GROUP = "ciso-office"
JUSTIFICATION = "HR need-to-know for Insider Risk (C14), bank change CHG-50001."
PROMOTION = "Diff, impact and shadow evaluation reviewed with the CISO office."
SERVICE_REQUEST = "SVC-REQ-50001"
FW_REQUEST = "FW-REQ-31402"
INCIDENT = "SEC-INC-48213"
RECORD_MARKERS = (
    "Office-Clients to Srv-Finance SMB until FSSO is live",
    "Finance share opened for all office clients",
    "Credential stealer on LAPTOP-ZH-0412",
    "Client Muster-Example reached 203.0.113.47",
    "Change of the access rules",
)
"""Titles and descriptions of the seeded work items: none may appear in a bundle."""
KNOWN_SINCE = NOW - timedelta(days=90)
"""When the directory rows were created (``users.created_at``)."""
CLOSED = "SVC-REQ-50002"
FOREIGN = "SVC-REQ-50003"


@dataclass(frozen=True)
class Person:
    principal: Principal
    eligible: tuple[Role, ...]
    idp_groups: tuple[str, ...] = ()


def _person(
    user_id: str,
    active: tuple[Role, ...],
    *,
    eligible: tuple[Role, ...] = (),
    groups: tuple[str, ...] = (),
    idp_groups: tuple[str, ...] = (),
) -> Person:
    principal = Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset((*active, Role.EMPLOYEE)),
        group_ids=frozenset(groups),
        max_classification=Classification.CONFIDENTIAL,
    )
    return Person(principal, (*active, *eligible, Role.EMPLOYEE), idp_groups or groups)


A, OWN = Role.PLATFORM_ADMIN, (OWNER_GROUP,)
PEOPLE: dict[str, Person] = {
    "admin1": _person("admin1", (A,)),
    "admin2": _person("admin2", (A,)),
    "admin3": _person("admin3", (A,)),
    "admin4": _person("admin4", (A,), eligible=(Role.ANALYST_L1,), idp_groups=("insider-risk",)),
    "sbrunner": _person("sbrunner", (Role.APPROVER,), groups=OWN),
    "owner2": _person(
        "owner2", (Role.APPROVER,), groups=OWN, idp_groups=(OWNER_GROUP, "insider-risk")
    ),
    "approver2": _person("approver2", (Role.APPROVER,)),
    "pfrei": _person(
        "pfrei", (Role.SOC_LEAD,), groups=("soc-l1",), idp_groups=("soc-l1", "insider-risk")
    ),
    "lmeier": _person("lmeier", (Role.ANALYST_L1,), groups=("soc-l1",)),
    "aweber": _person("aweber", (Role.AUDITOR,)),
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
    yield from scratch_database("cf024")


def _ticket(ticket_id: str, *, state: str, requester: str, created_by: str) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=TicketType.SERVICE_REQUEST,
        title="Change of the access rules",
        state=state,
        priority=Priority.LOW,
        classification=Classification.INTERNAL,
        assignment_group_id="service-desk",
        requester_id=requester,
        created_by=created_by,
        created_at=NOW - timedelta(days=2),
    )


async def seed(s: AsyncSession) -> None:
    s.add_all(
        User(
            id=p.principal.user_id,
            display_name=p.principal.display_name,
            roles=sorted({r.value for r in p.eligible}),
            group_ids=list(p.idp_groups),
            created_at=KNOWN_SINCE,
        )
        for p in PEOPLE.values()
    )
    s.add_all(
        [
            AssignmentGroup(id="soc-l1", name="SOC L1", capability=Capability.DETECTION),
            AssignmentGroup(
                id="service-desk", name="Service Desk", capability=Capability.TICKETING
            ),
            AssignmentGroup(
                id="firewall-ops", name="Firewall Ops", capability=Capability.FIREWALL_POLICY
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            _ticket(SERVICE_REQUEST, state="open", requester="admin1", created_by="admin2"),
            _ticket(CLOSED, state="closed", requester="admin1", created_by="admin2"),
            _ticket(FOREIGN, state="open", requester="lmeier", created_by="lmeier"),
            Ticket(
                id=FW_REQUEST,
                type=TicketType.FIREWALL_REQUEST,
                title=RECORD_MARKERS[0],
                description_md=RECORD_MARKERS[1],
                state="implemented",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="firewall-ops",
                requester_id="admin3",
                created_by="admin3",
                created_at=NOW - timedelta(days=60),
            ),
            Ticket(
                id=INCIDENT,
                type=TicketType.INCIDENT,
                title=RECORD_MARKERS[2],
                description_md=RECORD_MARKERS[3],
                state="contained",
                priority=Priority.HIGH,
                classification=Classification.CID,
                assignment_group_id="soc-l1",
                requester_id="lmeier",
                created_by="lmeier",
                created_at=NOW - timedelta(days=3),
            ),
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
            ["git", "-C", str(self.path), *args],  # noqa: S607 - git from PATH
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

    def baseline(self, *, suites: bool = True) -> None:
        """``config/rbac/`` = the shipped baseline, with the sample access suites."""
        for name, data in baseline_documents().items():
            self.write(f"config/rbac/{name}.yaml", data)
        if suites:
            for path in sorted(SUITES.glob("*.yaml")):
                self.write(f"config/rbac/tests/{path.name}", path.read_bytes())

    def edit(self, name: str, old: str, new: str) -> None:
        target = self.path / "config/rbac" / f"{name}.yaml"
        before = target.read_text()
        assert old in before, (name, old)
        target.write_text(before.replace(old, new, 1))

    def commit(self, message: str, *, email: str = "admin1@privatbank.example") -> str:
        self.git("add", "-A", email=email)
        self.git("commit", "-q", "--allow-empty", "-m", message, email=email)
        return self.git("rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    path = tmp_path / "repo"
    path.mkdir()
    repo = Repo(path)
    repo.git("init", "-q", "-b", "main")
    return repo


@pytest.fixture
def settings() -> ConfigApiSettings:
    return ConfigApiSettings(owner_group=OWNER_GROUP, baseline_on_start=False)


_ROW_SCOPE = (
    "vibesoar.max_classification",
    "vibesoar.ticket_grants",
    "vibesoar.system_scope",
    "vibesoar.unlinked_signals",
    "vibesoar.reclassify_approved",
    ACTOR_SETTING,
)


async def _row_scope(session: AsyncSession) -> dict[str, str]:
    """The transaction's row security settings, an unset one as the policies read it."""
    found: dict[str, str] = {}
    for name in _ROW_SCOPE:
        value = await session.scalar(select(func.current_setting(name, True)))
        unset = "internal" if name == "vibesoar.max_classification" else ""
        found[name] = value if isinstance(value, str) and value else unset
    return found


async def _set_row_scope(session: AsyncSession, settings: dict[str, str]) -> None:
    for name, value in settings.items():
        await session.execute(select(func.set_config(name, value, True)))


@pytest.fixture
def app(session: AsyncSession, caller: Caller, repo: Repo, settings: ConfigApiSettings) -> FastAPI:
    application = create_app()

    async def per_request() -> AsyncIterator[AsyncSession]:
        """Like ``kernel.db.get_session``: the request's scope ends with it, so the set-up
        after a request runs as it did before (FT-080). The scope the request kept ends;
        and since its savepoint is released into the test's transaction, which would keep
        the request's settings (clearance, grants, the declared actor) where production's
        transaction ends them, they are set back to what they were before the request."""
        before = await _row_scope(session)
        savepoint = await session.begin_nested()
        try:
            yield session
        except BaseException:
            if savepoint.is_active:
                await savepoint.rollback()
            raise
        else:
            if savepoint.is_active:
                await savepoint.commit()
        finally:
            end_kept_scope(session)
            await _set_row_scope(session, before)

    application.dependency_overrides[get_session] = per_request
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(
        repository=repo.path
    )
    application.dependency_overrides[get_config_settings] = lambda: settings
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
