"""A throwaway database per test session; each test runs in one rolled back transaction.

Demo rows are inserted as the owner, then the transaction switches to ``app_rw`` so row
level security applies like in production. The connector registry holds the SDK's
``FakeConnector`` (one action per risk class) and the queue is replaced by a recorder.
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
from sqlalchemy import Select, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.actions_api import get_registry
from vibesoar_api.identity.deps import get_deferrer
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connector_sdk.testing import FakeConnector
from vibesoar_contracts.enums import Capability, Classification, Priority, Role, TicketType
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import AssignmentGroup, GroupMember, OutboxEvent, Ticket, User
from vibesoar_db.settings import DbSettings, sqlalchemy_url

NOW = datetime(2026, 10, 30, 9, 0, tzinfo=UTC)
INCIDENT = "SEC-INC-48213"
OTHER_QUEUE = "SEC-INC-48300"
CID_INCIDENT = "SEC-INC-47702"


def _principal(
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
    "avogel": _principal("avogel", Role.INCIDENT_RESPONDER, groups=("soc-l2",)),
    "skaufmann": _principal("skaufmann", Role.INCIDENT_RESPONDER, groups=("soc-l2",)),
    "rkeller": _principal("rkeller", Role.ANALYST_L2, groups=("soc-l2",)),
    "lmeier": _principal("lmeier", Role.ANALYST_L1, groups=("soc-l2",)),
    "bfrei": _principal("bfrei", Role.ANALYST_L2, groups=("network-security",)),
    "pfrei": _principal("pfrei", Role.APPROVER, groups=("ciso-office",)),
    "msteiner": _principal("msteiner", Role.APPROVER, groups=("finance",)),
    "aweber": _principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "tadmin": _principal("tadmin", Role.PLATFORM_ADMIN),
    "nobody": _principal("nobody"),
}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_actions_{secrets.token_hex(4)}"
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
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(
                id="network-security", name="Network Security", capability=Capability.TICKETING
            ),
        ]
    )
    await s.flush()
    s.add_all(
        GroupMember(group_id="soc-l2", user_id=u)
        for u in ("avogel", "skaufmann", "rkeller", "lmeier")
    )
    s.add(GroupMember(group_id="network-security", user_id="bfrei"))
    for ticket_id, group, classification in (
        (INCIDENT, "soc-l2", Classification.CONFIDENTIAL),
        (OTHER_QUEUE, "network-security", Classification.INTERNAL),
        (CID_INCIDENT, "soc-l2", Classification.CID),
    ):
        s.add(
            Ticket(
                id=ticket_id,
                type=TicketType.INCIDENT,
                title="Credential stealer",
                state="contained",
                priority=Priority.HIGH,
                classification=classification,
                cid_fields=["descriptionMd"] if classification is Classification.CID else [],
                assignment_group_id=group,
                assignee_id="avogel" if group == "soc-l2" else "bfrei",
                created_at=datetime(2026, 10, 27, 8, tzinfo=UTC),
            )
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

    def use(self, name: str) -> None:
        self.principal = PRINCIPALS[name]


@dataclass
class Deferred:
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
async def registry() -> ConnectorRegistry:
    registry = ConnectorRegistry()
    await registry.register(FakeConnector())
    return registry


@pytest.fixture
def app(
    session: AsyncSession, caller: Caller, deferred: Deferred, registry: ConnectorRegistry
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
    application.dependency_overrides[get_now] = lambda: NOW
    application.dependency_overrides[get_deferrer] = lambda: deferred
    application.dependency_overrides[get_registry] = lambda: registry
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
