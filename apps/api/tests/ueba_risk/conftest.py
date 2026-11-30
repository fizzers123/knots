"""A throwaway database per test session (pattern of ``apps/api/tests/signals``).

Each test runs in one transaction that is rolled back afterwards. The demo rows are
inserted as the database owner, then the transaction switches to ``SET LOCAL ROLE app_rw``,
so every request runs as a non-owner and row level security applies as in production.

The world: the departing relationship manager ``u10227`` (SEC-INC-48198), scored by the
UEBA worker's own code (``worker_scores``) with three finished decisions; their laptop;
a signal of a confidential SOC L2 incident and an activity entry of an internal one that
name the user; a ``cid`` incident whose signal names the user too (hidden below ``cid``);
an unrelated incident; the teams SOC L2 and Insider Risk (the UEBA capability's team).
"""

import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_contracts.decisions import DecisionStatus, FallbackReason
from vibesoar_contracts.enums import (
    ActivityKind,
    Capability,
    Classification,
    EdgeKind,
    EntityKind,
    Priority,
    Role,
    TicketType,
)
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActivityEntry,
    AssignmentGroup,
    Decision,
    Edge,
    Entity,
    EntityAlias,
    GroupMember,
    Signal,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy import HR_GRANT

from .worker_scores import DEPARTING, attributes, record

NOW = datetime(2026, 10, 30, 9, 30, tzinfo=UTC)
USER = "user:u10227"
DEVICE = "device:laptop-zh-0322"
SIGNAL_INCIDENT = "SEC-INC-48198"
ACTIVITY_INCIDENT = "SEC-INC-48301"
CID_INCIDENT = "SEC-INC-48302"
OTHER_INCIDENT = "SEC-INC-48303"
DECIDED_DAYS = (3, 2, 1)
"""Days before ``NOW`` of the three finished decisions of the user."""


def make_principal(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
    clearance: Classification = Classification.CONFIDENTIAL,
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
    "rkeller": make_principal("rkeller", Role.ANALYST_L2, groups=("soc-l2",)),
    "avogel": make_principal("avogel", Role.ANALYST_L1, groups=("soc-l2",)),
    "pfrei": make_principal(
        "pfrei",
        Role.INCIDENT_RESPONDER,
        groups=("soc-l2", "insider-risk"),
        grants=frozenset({HR_GRANT}),
    ),
    "hr_l1": make_principal(
        "hr_l1", Role.ANALYST_L1, groups=("soc-l2",), grants=frozenset({HR_GRANT})
    ),
    "aweber": make_principal(
        "aweber", Role.AUDITOR, clearance=Classification.CID, grants=frozenset({HR_GRANT})
    ),
    "tadmin": make_principal(
        "tadmin", Role.PLATFORM_ADMIN, clearance=Classification.CID, grants=frozenset({HR_GRANT})
    ),
    "jmeier": make_principal("jmeier", Role.EMPLOYEE),
}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_ueba_risk_{secrets.token_hex(4)}"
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


def _incident(ticket_id: str, title: str, classification: Classification, days: int) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=TicketType.INCIDENT,
        title=title,
        state="in_progress",
        priority=Priority.HIGH,
        classification=classification,
        cid_fields=["title"] if classification is Classification.CID else [],
        assignment_group_id="soc-l2",
        assignee_id="rkeller",
        created_at=NOW - timedelta(days=days),
    )


def _signal(key: str, ticket_id: str, classification: Classification) -> Signal:
    return Signal(
        id=uuid.uuid5(uuid.NAMESPACE_URL, f"test:ueba-risk:{key}"),
        source_id="dlp-gateway",
        external_id=f"dlp-{key}",
        kind=SignalKind.ALERT,
        severity=SignalSeverity.HIGH,
        title="DLP logged: Client data - removable media",
        observed_at=NOW - timedelta(hours=2),
        received_at=NOW - timedelta(hours=2),
        entity_refs=[USER, DEVICE],
        ticket_id=ticket_id,
        disposition=SignalDisposition.CORRELATED,
        classification=classification,
    )


async def _seed(s: AsyncSession) -> None:
    s.add_all(User(id=u, display_name=u.capitalize()) for u in PRINCIPALS)
    s.add_all(
        [
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(id="insider-risk", name="Insider Risk", capability=Capability.UEBA),
        ]
    )
    await s.flush()
    s.add_all(
        [
            GroupMember(group_id="soc-l2", user_id="rkeller"),
            GroupMember(group_id="soc-l2", user_id="avogel"),
            GroupMember(group_id="insider-risk", user_id="pfrei"),
        ]
    )
    s.add_all(
        [
            _incident(
                SIGNAL_INCIDENT, "DLP and UEBA: departing RM", Classification.CONFIDENTIAL, 1
            ),
            _incident(ACTIVITY_INCIDENT, "Sign-in from Konstanz", Classification.INTERNAL, 2),
            _incident(CID_INCIDENT, "Demo Client List B exported", Classification.CID, 3),
            _incident(OTHER_INCIDENT, "Unrelated phishing", Classification.INTERNAL, 4),
        ]
    )
    s.add_all(
        [
            Entity(
                id=USER,
                kind=EntityKind.USER,
                display_name="Demo Employee C (u10227)",
                attributes={"department": "Client Advisory ZH", **attributes(DEPARTING)},
                sources=["active-directory", "ueba"],
            ),
            Entity(
                id=DEVICE,
                kind=EntityKind.DEVICE,
                display_name="LAPTOP-ZH-0322",
                attributes={},
                sources=["defender-endpoint"],
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            EntityAlias(alias=USER, entity_id=USER, source="active-directory"),
            EntityAlias(alias="user:u10227@corp.example", entity_id=USER, source="entra-id"),
            Edge(from_id=USER, to_id=DEVICE, kind=EdgeKind.LOGGED_ON_TO, sources=["nac"]),
            _signal("conf", SIGNAL_INCIDENT, Classification.CONFIDENTIAL),
            _signal("cid", CID_INCIDENT, Classification.CID),
            ActivityEntry(
                ticket_id=ACTIVITY_INCIDENT,
                kind=ActivityKind.SYSTEM,
                text_md="KNOTS resolved the sign-in to the user",
                entity_ref="user:u10227@corp.example",
                classification=Classification.INTERNAL,
                created_at=NOW - timedelta(days=2),
            ),
            *(
                Decision(
                    point=DecisionPoint.UEBA_USER_RISK,
                    subject=USER,
                    status=DecisionStatus.FALLBACK,
                    requested_at=NOW - timedelta(days=days, minutes=1),
                    decided_at=NOW - timedelta(days=days),
                    fallback_reason=FallbackReason.NO_FLOW,
                    record=record(DEPARTING).model_dump(mode="json", by_alias=True),
                )
                for days in DECIDED_DAYS
            ),
            Decision(
                point=DecisionPoint.UEBA_USER_RISK,
                subject=USER,
                status=DecisionStatus.PENDING,
                requested_at=NOW - timedelta(minutes=5),
                input={"today": "2026-10-30"},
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
    principal: Principal = field(default_factory=lambda: PRINCIPALS["rkeller"])

    def use(self, name: str) -> None:
        self.principal = PRINCIPALS[name]


@pytest.fixture
def caller() -> Caller:
    return Caller()


@pytest.fixture
def app(session: AsyncSession, caller: Caller) -> FastAPI:
    application = create_app()

    async def shared_session() -> AsyncIterator[AsyncSession]:
        yield session

    application.dependency_overrides[get_session] = shared_session
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: NOW
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http
