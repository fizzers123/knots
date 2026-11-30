"""A throwaway database per test session (pattern of ``packages/db/tests/conftest.py``).

Each test runs in one transaction that is rolled back afterwards. Demo rows are inserted
as the database owner, then the transaction switches to ``SET LOCAL ROLE app_rw``, so
every request runs as a non-owner and row level security applies like in production.
Each request gets its own savepoint (released on success, rolled back on error), which
mirrors the kernel's transaction per request.
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import Select, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_contracts.enums import (
    Capability,
    Classification,
    ContextSectionKind,
    ContextStatus,
    EntityKind,
    Priority,
    Role,
    TicketType,
)
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    AssignmentGroup,
    ContextSection,
    Entity,
    GroupMember,
    OutboxEvent,
    Provenance,
    SlaPolicy,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url

NOW = datetime(2026, 10, 30, 9, 0, tzinfo=UTC)
"""A Friday, so working-day SLA targets cross a weekend."""

INCIDENT = "SEC-INC-48213"
CID_INCIDENT = "SEC-INC-47702"
FW_REQ = "FW-REQ-31402"
RULE_88 = "firewall_rule:fw-zh-01-88"


def make_principal(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
    clearance: Classification = Classification.INTERNAL,
    grants: frozenset[str] = frozenset(),
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=clearance,
        grants=grants,
    )


PRINCIPALS: dict[str, Principal] = {
    "rkeller": make_principal(
        "rkeller", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
    ),
    "skaufmann": make_principal(
        "skaufmann", Role.INCIDENT_RESPONDER, groups=("soc-l2",), clearance=Classification.CID
    ),
    "lmeier": make_principal("lmeier", Role.ANALYST_L1, groups=("network-security",)),
    "jmeier": make_principal("jmeier", Role.ANALYST_L1, groups=("service-desk",)),
    "msteiner": make_principal(
        "msteiner",
        Role.APPROVER,
        groups=("network-security",),
        clearance=Classification.CONFIDENTIAL,
    ),
    "pfrei": make_principal("pfrei", Role.APPROVER, groups=("ciso-office",)),
    "rhuber": make_principal("rhuber", Role.APPROVER, groups=("finance",)),
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN, clearance=Classification.CID),
    "newcomer": make_principal("newcomer", Role.ANALYST_L1, groups=("service-desk",)),
}
"""``newcomer`` is not in the users table: the API adds it on its first ticket."""

MEMBERS = {
    "soc-l2": ("rkeller", "skaufmann"),
    "network-security": ("lmeier", "msteiner"),
    "service-desk": ("jmeier",),
    "ciso-office": ("pfrei",),
    "finance": ("rhuber",),
}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_tickets_{secrets.token_hex(4)}"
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
    s.add_all(User(id=u, display_name=u.capitalize()) for u in PRINCIPALS if u != "newcomer")
    s.add(User(id="former", display_name="Former Staff", active=False))
    s.add_all(
        [
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(
                id="network-security",
                name="Network Security",
                capability=Capability.FIREWALL_POLICY,
            ),
            AssignmentGroup(
                id="service-desk", name="Service Desk", capability=Capability.TICKETING
            ),
            AssignmentGroup(id="ciso-office", name="CISO Office", capability=Capability.TICKETING),
            AssignmentGroup(id="finance", name="Finance", capability=Capability.TICKETING),
            SlaPolicy(
                id="incident-high",
                name="Incident high",
                priority=Priority.HIGH,
                targets={
                    "targets": [
                        {"name": "containment", "minutes": 60},
                        {"name": "analyst-review", "minutes": 240},
                        {"name": "resolution", "minutes": 4320, "businessHours": True},
                    ]
                },
            ),
            SlaPolicy(
                id="incident-critical",
                name="Incident critical",
                priority=Priority.CRITICAL,
                targets={"containment": 30, "resolution": 1440},
            ),
            SlaPolicy(
                id="request-medium",
                name="Request medium",
                priority=Priority.MEDIUM,
                targets={"resolution": {"minutes": 2880, "businessHours": True}},
            ),
            SlaPolicy(id="broken", name="Broken", priority=Priority.LOW, targets={"x": "y"}),
        ]
    )
    await s.flush()
    s.add_all(GroupMember(group_id=g, user_id=u) for g, users in MEMBERS.items() for u in users)
    s.add(GroupMember(group_id="soc-l2", user_id="former"))
    s.add_all(
        [
            Ticket(
                id=INCIDENT,
                type=TicketType.INCIDENT,
                title="Credential stealer on LAPTOP-ZH-0412",
                state="contained",
                priority=Priority.HIGH,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id="soc-l2",
                assignee_id="rkeller",
                created_at=datetime(2026, 10, 20, 8, tzinfo=UTC),
            ),
            Ticket(
                id=CID_INCIDENT,
                type=TicketType.INCIDENT,
                title="Client statement sent to the wrong recipient",
                description_md="Client Example Muster, account 0000-0000.",
                state="in_progress",
                priority=Priority.MEDIUM,
                classification=Classification.CID,
                cid_fields=["descriptionMd"],
                assignment_group_id="soc-l2",
                created_at=datetime(2026, 9, 2, 13, tzinfo=UTC),
            ),
            Ticket(
                id=FW_REQ,
                type=TicketType.FIREWALL_REQUEST,
                title="Finance clients to Srv-Finance SMB",
                state="waiting_for_approval",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="network-security",
                requester_id="jmeier",
                created_by="jmeier",
                created_at=datetime(2026, 10, 1, 7, tzinfo=UTC),
            ),
            Entity(id=RULE_88, kind=EntityKind.FIREWALL_RULE, display_name="Rule #88"),
        ]
    )
    await s.flush()
    s.add_all(
        [
            Provenance(
                object_id=RULE_88,
                request_ticket_id=FW_REQ,
                business_owner_id="rhuber",
                technical_owner_group_id="network-security",
                reason="Finance staff need SMB to Srv-Finance.",
            ),
            ContextSection(
                ticket_id=CID_INCIDENT,
                kind=ContextSectionKind.EMAIL,
                status=ContextStatus.OK,
                source="mail-gateway",
                message="Recipient Example Muster",
                data={"recipient": "muster@client.example"},
            ),
            ContextSection(
                ticket_id=INCIDENT,
                kind=ContextSectionKind.NETWORK,
                status=ContextStatus.DEGRADED,
                message="Proxy logs unreachable",
            ),
            ContextSection(
                ticket_id=INCIDENT,
                kind=ContextSectionKind.ENDPOINT,
                status=ContextStatus.OK,
                source="defender",
                data={"isolated": True},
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
    """Who calls and when. Tests switch with ``caller.use("pfrei")``."""

    principal: Principal = field(default_factory=lambda: PRINCIPALS["rkeller"])
    now: datetime = NOW

    def use(self, name: str) -> None:
        self.principal = PRINCIPALS[name]


@pytest.fixture
def caller() -> Caller:
    return Caller()


@pytest.fixture
def app(session: AsyncSession, caller: Caller) -> FastAPI:
    application = create_app()

    async def per_request() -> AsyncIterator[AsyncSession]:
        savepoint = await session.begin_nested()
        try:
            yield session
        except BaseException:
            if savepoint.is_active:
                await savepoint.rollback()
            raise
        released_by_a_read_audited_commit = not savepoint.is_active
        if not released_by_a_read_audited_commit:
            await savepoint.commit()

    application.dependency_overrides[get_session] = per_request
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


@pytest.fixture
async def anonymous(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """A client without an authenticated principal."""
    del app.dependency_overrides[get_principal]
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
