"""A throwaway database per test session (pattern of ``tests/tickets/conftest.py``).

Each test runs in one rolled-back transaction: rows go in as the database owner, then
``SET LOCAL ROLE app_rw`` so every request runs as a non-owner under row level security
(never as the owner), with a savepoint per request. ``ticket_tags`` is forced row level
security for ``app_rw``: the tests tag work items as KNOTS does, in system scope
(:func:`tag_as_knots`), the only way a system tag such as ``testing`` gets on an item.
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
from vibesoar_contracts.content_tests import CANARY_TEAM_ID
from vibesoar_contracts.enums import Capability, Classification, Priority, Role, TicketType
from vibesoar_contracts.tags import TagColor, TagKind
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    AssignmentGroup,
    GroupMember,
    OutboxEvent,
    Tag,
    Ticket,
    TicketTag,
    User,
)
from vibesoar_db.rls import SYSTEM_SCOPE_SQL
from vibesoar_db.settings import DbSettings, sqlalchemy_url

NOW = datetime(2026, 10, 30, 9, 0, tzinfo=UTC)

INCIDENT = "SEC-INC-48213"
"""A real incident of SOC L2, assigned to R. Keller."""
REHEARSAL = "SEC-INC-60001"
"""A rehearsal in SOC L2, assigned to R. Keller, tagged ``testing``."""
CANARY = "SEC-INC-60002"
"""A canary work item of the system team ``knots-canary``, tagged ``testing``."""
OTHER = "SEC-INC-48240"
"""Another real incident of SOC L2."""
REQUEST = "SVC-REQ-48150"
"""Jana Meier's own request (she reads it in the requester view)."""

THIRD_PARTY = "third-party"
DDOS = "ddos"
RETIRED = "phishing-campaign-2026-08"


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
    "rkeller": make_principal("rkeller", Role.ANALYST_L2, groups=("soc-l2",)),
    "pfrei": make_principal(
        "pfrei",
        Role.INCIDENT_RESPONDER,
        Role.SOC_LEAD,
        groups=("soc-l2",),
        clearance=Classification.CID,
    ),
    "avogel": make_principal("avogel", Role.ANALYST_L1, groups=("soc-l1",)),
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN, clearance=Classification.CID),
    "jmeier": make_principal("jmeier", Role.EMPLOYEE, clearance=Classification.INTERNAL),
}
DISPLAY_NAMES = {"rkeller": "Reto Keller", "pfrei": "Petra Frei", "jmeier": "Jana Meier"}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_tags_{secrets.token_hex(4)}"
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


def _incident(ticket_id: str, title: str, group: str, assignee: str | None) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=TicketType.INCIDENT,
        title=title,
        state="in_progress",
        priority=Priority.HIGH,
        classification=Classification.CONFIDENTIAL,
        assignment_group_id=group,
        assignee_id=assignee,
        created_at=datetime(2026, 10, 29, 8, tzinfo=UTC),
    )


async def _seed(s: AsyncSession) -> None:
    s.add_all(User(id=u, display_name=DISPLAY_NAMES.get(u, u.capitalize())) for u in PRINCIPALS)
    s.add_all(
        [
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(id="soc-l1", name="SOC L1", capability=Capability.DETECTION),
            AssignmentGroup(
                id="service-desk", name="Service Desk", capability=Capability.TICKETING
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            GroupMember(group_id="soc-l2", user_id="rkeller"),
            GroupMember(group_id="soc-l2", user_id="pfrei"),
            GroupMember(group_id="soc-l1", user_id="avogel"),
            Tag(
                id=THIRD_PARTY,
                label="Third party",
                kind=TagKind.TEAM,
                color=TagColor.WARNING,
                created_by="pfrei",
            ),
            Tag(id=DDOS, label="DDoS", kind=TagKind.TEAM, created_by="pfrei"),
            Tag(
                id=RETIRED,
                label="Phishing campaign 2026-08",
                kind=TagKind.TEAM,
                active=False,
                created_by="pfrei",
            ),
            _incident(INCIDENT, "Malware contained on LAPTOP-ZH-0412", "soc-l2", "rkeller"),
            _incident(REHEARSAL, "Canary rehearsal beacon", "soc-l2", "rkeller"),
            _incident(CANARY, "Canary check defender-xdr", CANARY_TEAM_ID, None),
            _incident(OTHER, "Beacon on Payments Hub TEST", "soc-l2", None),
            Ticket(
                id=REQUEST,
                type=TicketType.SERVICE_REQUEST,
                title="New Defender device group",
                state="open",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="service-desk",
                requester_id="jmeier",
                created_by="jmeier",
                source="portal",
                created_at=datetime(2026, 10, 28, 8, tzinfo=UTC),
            ),
        ]
    )
    await s.flush()


async def tag_as_knots(session: AsyncSession, ticket_id: str, tag_id: str) -> None:
    """Tag a work item the way KNOTS' own writers do: in system scope, then back."""
    await session.execute(SYSTEM_SCOPE_SQL)
    try:
        session.add(TicketTag(ticket_id=ticket_id, tag_id=tag_id))
        await session.flush()
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def observe[T](session: AsyncSession, statement: Select[T]) -> list[T]:
    """Read like a system writer (forced RLS), then drop system scope again."""
    await session.execute(SYSTEM_SCOPE_SQL)
    try:
        return list(await session.scalars(statement))
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def tags_on(session: AsyncSession, ticket_id: str) -> list[str]:
    return await observe(
        session,
        select(TicketTag.tag_id).where(TicketTag.ticket_id == ticket_id).order_by(TicketTag.tag_id),
    )


async def outbox_count(session: AsyncSession) -> int:
    [count] = await observe(session, select(func.count()).select_from(OutboxEvent))
    return int(count)


async def outbox_since(session: AsyncSession, count: int) -> list[OutboxEvent]:
    return await observe(session, select(OutboxEvent).order_by(OutboxEvent.id).offset(count))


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
                await tag_as_knots(db, REHEARSAL, "testing")
                await tag_as_knots(db, CANARY, "testing")
                await tag_as_knots(db, OTHER, DDOS)
                await tag_as_knots(db, REQUEST, THIRD_PARTY)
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
        if savepoint.is_active:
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
