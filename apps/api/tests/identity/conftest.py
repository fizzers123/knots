"""A throwaway database per test session (pattern of ``packages/db/tests/conftest.py``).

Each test runs in one transaction that is rolled back afterwards. Demo rows are inserted
as the database owner, then the transaction switches to ``SET LOCAL ROLE app_rw``, so
requests, the reconciler, the worker's action engine and the activity consumer all run
as a non-owner and row level security applies. Each request gets its own savepoint.
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import Select, func, select, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.identity.deps import get_deferrer
from vibesoar_api.identity.reconciler import ReconcileReport, reconcile
from vibesoar_api.identity.store import ensure_user, load_group, register_group, seed_membership
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_contracts.enums import (
    ActionRunStatus,
    ApprovalDecision,
    ApprovalSubjectType,
    Capability,
    Classification,
    Priority,
    Role,
    TicketType,
)
from vibesoar_contracts.identity import Directory
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActionRun,
    Approval,
    AssignmentGroup,
    GroupMember,
    OutboxEvent,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url

NOW = datetime(2026, 10, 30, 9, 0, tzinfo=UTC)
INCIDENT = "SEC-INC-48213"
JANA = "jmeier"
JANA_GROUPS: dict[str, str] = {
    "gg-zh-office-users": "ACC-REQ-27760",
    "gg-zh-client-advisory": "ACC-REQ-29815",
    "gg-fs-zh01-finance-rw": "ACC-REQ-30551",
}
"""Each of her groups with the request ticket that granted it."""
ENTRA_FINANCE = "3a6f1c2e-9b4d-4e7a-8c15-2d9e7f0b6a41"


def make_principal(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
    clearance: Classification = Classification.CONFIDENTIAL,
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=clearance,
    )


PRINCIPALS: dict[str, Principal] = {
    "avogel": make_principal("avogel", Role.INCIDENT_RESPONDER, groups=("soc-l2",)),
    "skaufmann": make_principal("skaufmann", Role.INCIDENT_RESPONDER, groups=("soc-l2",)),
    "rkeller": make_principal("rkeller", Role.ANALYST_L2, groups=("soc-l2",)),
    "lmeier": make_principal("lmeier", Role.ANALYST_L1, groups=("soc-l2",)),
    "lhofer": make_principal("lhofer", Role.ANALYST_L1, groups=("iam",)),
    "bfrei": make_principal("bfrei", Role.ANALYST_L2, groups=("network-security",)),
    "msteiner": make_principal("msteiner", Role.APPROVER, groups=("finance",)),
    "nbaumann": make_principal("nbaumann", Role.APPROVER, groups=("client-advisory",)),
    "pfrei": make_principal("pfrei", Role.APPROVER, groups=("ciso-office",)),
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN),
}

GROUP_OWNERS: dict[str, tuple[str, Directory, str | None]] = {
    "gg-zh-office-users": ("nbaumann", Directory.ACTIVE_DIRECTORY, None),
    "gg-zh-client-advisory": ("nbaumann", Directory.ACTIVE_DIRECTORY, None),
    "gg-zh-finance": ("msteiner", Directory.ACTIVE_DIRECTORY, None),
    "gg-fs-zh01-finance-rw": ("msteiner", Directory.ACTIVE_DIRECTORY, None),
    "gg-zh-soc": ("pfrei", Directory.ACTIVE_DIRECTORY, None),
    "sg-m365-finance-apps": ("msteiner", Directory.ENTRA_ID, ENTRA_FINANCE),
}
GROUP_NAMES = {
    "gg-zh-office-users": "GG-ZH-Office-Users",
    "gg-zh-client-advisory": "GG-ZH-Client-Advisory",
    "gg-zh-finance": "GG-ZH-Finance",
    "gg-fs-zh01-finance-rw": "GG-FS-ZH01-Finance-RW",
    "gg-zh-soc": "GG-ZH-SOC",
    "sg-m365-finance-apps": "SG-M365-Finance-Apps",
}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_identity_{secrets.token_hex(4)}"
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
    s.add_all(User(id=u, display_name=u.capitalize()) for u in PRINCIPALS)
    s.add_all(
        [
            User(id=JANA, display_name="Jana Meier"),
            User(id="tmeyer", display_name="Tim Meyer"),
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(id="iam", name="Identity & Access", capability=Capability.IDENTITY),
            AssignmentGroup(
                id="network-security", name="Network Security", capability=Capability.TICKETING
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            GroupMember(group_id="soc-l2", user_id="avogel"),
            GroupMember(group_id="soc-l2", user_id="skaufmann"),
            GroupMember(group_id="soc-l2", user_id="rkeller"),
            GroupMember(group_id="soc-l2", user_id="lmeier"),
            GroupMember(group_id="iam", user_id="lhofer"),
            Ticket(
                id=INCIDENT,
                type=TicketType.INCIDENT,
                title="Credential stealer on LAPTOP-ZH-0412",
                state="contained",
                priority=Priority.HIGH,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id="soc-l2",
                assignee_id="avogel",
                created_at=datetime(2026, 10, 27, 8, tzinfo=UTC),
            ),
        ]
    )
    for group_id, request in JANA_GROUPS.items():
        s.add(
            Ticket(
                id=request,
                type=TicketType.ACCESS_REQUEST,
                title=f"Access to {GROUP_NAMES[group_id]}",
                state="implemented",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="iam",
                requester_id="lhofer",
                created_by="lhofer",
                created_at=datetime(2025, 3, 1, 8, tzinfo=UTC),
            )
        )
    await s.flush()
    for group_id, request in JANA_GROUPS.items():
        owner = GROUP_OWNERS[group_id][0]
        for step, approver in ((1, owner), (2, "pfrei")):
            s.add(
                Approval(
                    subject_type=ApprovalSubjectType.TICKET,
                    subject_id=request,
                    step=step,
                    requested_by="lhofer",
                    approver_group_id="iam",
                    approver_id=approver,
                    decision=ApprovalDecision.APPROVE,
                    decided_at=datetime(2025, 3, 2, 8, tzinfo=UTC),
                )
            )
    for group_id, (owner, directory, cloud) in GROUP_OWNERS.items():
        await register_group(
            s,
            group_id=group_id,
            display_name=GROUP_NAMES[group_id],
            directory=directory,
            owner_id=owner,
            technical_owner_group_id="iam",
            cloud_object_id=cloud,
            reason="Directory import",
        )
    await register_group(
        s,
        group_id="gg-orphan",
        display_name="GG-Orphan",
        directory=Directory.ACTIVE_DIRECTORY,
        owner_id=None,
    )
    await ensure_user(s, JANA, "Jana Meier")
    await ensure_user(s, "tmeyer", "Tim Meyer")
    for login in ("msteiner", "nbaumann"):
        await ensure_user(s, login, login.capitalize())
    for group_id, request in JANA_GROUPS.items():
        group = await load_group(s, group_id)
        assert group is not None
        await seed_membership(
            s,
            user_id=JANA,
            group=group,
            request_ticket_id=request,
            reason=f"Client advisory work needs {GROUP_NAMES[group_id]}",
            now=datetime(2025, 3, 3, 8, tzinfo=UTC),
            next_review_at=datetime(2026, 3, 3, 8, tzinfo=UTC),
        )
    await s.flush()


@pytest.fixture
async def connection(database_url: str) -> AsyncIterator[AsyncConnection]:
    engine = create_async_engine(sqlalchemy_url(database_url), poolclass=NullPool)
    try:
        async with engine.connect() as conn:
            transaction = await conn.begin()
            try:
                yield conn
            finally:
                await transaction.rollback()
    finally:
        await engine.dispose()


@pytest.fixture
async def session(connection: AsyncConnection) -> AsyncIterator[AsyncSession]:
    db = AsyncSession(
        bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
    )
    try:
        await _seed(db)
        await db.execute(text("SET LOCAL ROLE app_rw"))
        yield db
    finally:
        await db.close()


@dataclass
class Caller:
    principal: Principal = field(default_factory=lambda: PRINCIPALS["avogel"])
    now: datetime = NOW

    def use(self, name: str) -> None:
        self.principal = PRINCIPALS[name]


@dataclass
class Deferred:
    """Stands in for the queue: remembers which runs the API deferred."""

    run_ids: list[UUID] = field(default_factory=list)

    async def __call__(self, session: AsyncSession, run_id: UUID) -> None:
        self.run_ids.append(run_id)


@pytest.fixture
def caller() -> Caller:
    return Caller()


@pytest.fixture
def deferred() -> Deferred:
    return Deferred()


@pytest.fixture
def app(session: AsyncSession, caller: Caller, deferred: Deferred) -> FastAPI:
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
    application.dependency_overrides[get_deferrer] = lambda: deferred
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


async def _observe_outbox[T](session: AsyncSession, statement: Select[T]) -> list[T]:
    """The test reads the whole outbox like a system writer (RLS since 0010), then drops
    system scope again so the next request runs exactly as in production."""
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        return list(await session.scalars(statement))
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def outbox_count(session: AsyncSession) -> int:
    [count] = await _observe_outbox(session, select(func.count()).select_from(OutboxEvent))
    return int(count)


async def outbox_since(session: AsyncSession, count: int) -> list[OutboxEvent]:
    """Events added after the first ``count`` rows."""
    return await _observe_outbox(
        session, select(OutboxEvent).order_by(OutboxEvent.id).offset(count)
    )


async def run_reconciler(
    session: AsyncSession, deferred: Deferred, now: datetime = NOW
) -> ReconcileReport:
    async with session.begin_nested():
        report = await reconcile(session, now, deferred)
    assert report.errors == 0, report
    return report


async def finish_runs(
    session: AsyncSession,
    deferred: Deferred,
    status: ActionRunStatus = ActionRunStatus.SUCCEEDED,
) -> int:
    """Stands in for the worker: every deferred, queued run ends with ``status``."""
    ids = list(deferred.run_ids)
    deferred.run_ids.clear()
    if not ids:
        return 0
    done = await session.scalars(
        update(ActionRun)
        .where(ActionRun.id.in_(ids), ActionRun.status == ActionRunStatus.QUEUED)
        .values(status=status, finished_at=NOW, result={"message": "done"})
        .returning(ActionRun.id)
    )
    return len(list(done))


async def create_ticket(
    client: httpx.AsyncClient,
    caller: Caller,
    who: str,
    ticket_type: str,
    title: str = "Identity request",
) -> str:
    previous = caller.principal
    caller.use(who)
    response = await client.post(
        "/tickets",
        json={
            "type": ticket_type,
            "title": title,
            "priority": "medium",
            "assignmentGroupId": "iam",
        },
    )
    caller.principal = previous
    assert response.status_code == 201, response.text
    ticket_id: str = response.json()["id"]
    return ticket_id
