"""A throwaway database per test session (pattern of ``apps/api/tests/tickets``).

Each test runs in one transaction that is rolled back afterwards. Demo rows are inserted
as the database owner, then the transaction switches to ``SET LOCAL ROLE app_rw``, so
every request runs as a non-owner and row level security on ``signals`` applies like in
production.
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
from vibesoar_api.signals.routes import get_now
from vibesoar_api.tickets.deps import get_now as tickets_now
from vibesoar_contracts.enums import Capability, Classification, Priority, Role, TicketType
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    AssignmentGroup,
    GroupMember,
    Signal,
    SignalIntakeCounter,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url

NOW = datetime(2026, 10, 30, 9, 30, tzinfo=UTC)
INCIDENT = "SEC-INC-48213"
CID_INCIDENT = "SEC-INC-47702"
FW_REQ = "FW-REQ-31402"


def make_principal(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
    clearance: Classification = Classification.INTERNAL,
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=clearance,
    )


PRINCIPALS: dict[str, Principal] = {
    "rkeller": make_principal(
        "rkeller", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
    ),
    "skaufmann": make_principal(
        "skaufmann", Role.INCIDENT_RESPONDER, groups=("soc-l2",), clearance=Classification.CID
    ),
    "avogel": make_principal("avogel", Role.ANALYST_L1, groups=("soc-l1",)),
    "lmeier": make_principal(
        "lmeier",
        Role.ANALYST_L1,
        groups=("network-security",),
        clearance=Classification.CONFIDENTIAL,
    ),
    "msteiner": make_principal(
        "msteiner",
        Role.APPROVER,
        groups=("network-security",),
        clearance=Classification.CONFIDENTIAL,
    ),
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN, clearance=Classification.CID),
    "slead": make_principal(
        "slead", Role.SOC_LEAD, groups=("soc-l1",), clearance=Classification.CONFIDENTIAL
    ),
    "jmeier": make_principal("jmeier", Role.EMPLOYEE),
}


@dataclass(frozen=True)
class SeedSignal:
    key: str
    source_id: str
    external_id: str
    kind: SignalKind
    severity: SignalSeverity
    title: str
    minutes_ago: int
    lag_seconds: int
    disposition: SignalDisposition
    classification: Classification
    ticket_id: str | None = None
    entity_refs: tuple[str, ...] = ()

    @property
    def id(self) -> str:
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"test:{self.key}"))

    @property
    def received_at(self) -> datetime:
        return NOW - timedelta(minutes=self.minutes_ago)


A = SignalKind.ALERT
D = SignalDisposition
C = Classification
S = SignalSeverity
SIGNALS: tuple[SeedSignal, ...] = (
    SeedSignal("linked", "defender-xdr", "da-1", A, S.HIGH, "Credential stealer on LAPTOP-ZH-0412",
               20, 28, D.CORRELATED, C.CONFIDENTIAL, INCIDENT, ("device:laptop-zh-0412",)),
    SeedSignal("request", "portal", "r-1", SignalKind.PORTAL_REPORT, S.LOW, "Security report",
               200, 1, D.CORRELATED, C.INTERNAL, FW_REQ),
    SeedSignal("unlinked", "sentinel", "s-1", A, S.LOW, "Sign-in from Lisbon for u10011",
               40, 120, D.NEW, C.INTERNAL, None, ("user:u10011",)),
    SeedSignal("unlinked-conf", "entra-id-protection", "e-1", A, S.MEDIUM, "Risky sign-in u10012",
               50, 300, D.NEW, C.CONFIDENTIAL),
    SeedSignal("unlinked-cid", "dlp-gateway", "dlp-1", A, S.MEDIUM, "DLP blocked: Client data",
               10, 5, D.NEW, C.CID),
    SeedSignal("linked-cid", "dlp-gateway", "dlp-2", A, S.HIGH, "DLP blocked: Client export",
               70, 5, D.CORRELATED, C.CID, CID_INCIDENT),
    SeedSignal("suppressed", "fortianalyzer", "f-1", SignalKind.EVENT, S.INFORMATIONAL,
               "Denied outbound connection from 192.0.2.45 (traffic)", 90, 12,
               D.SUPPRESSED, C.INTERNAL),
    SeedSignal("old", "fortianalyzer", "f-2", SignalKind.EVENT, S.LOW, "Denied inbound (traffic)",
               60 * 30, 10, D.FALSE_POSITIVE, C.INTERNAL),
    SeedSignal("dlp-conf", "dlp-gateway", "dlp-3", A, S.MEDIUM, "DLP blocked: Confidential upload",
               30, 5, D.NEW, C.CONFIDENTIAL),
)  # fmt: skip  # one signal per two lines, its fields in the dataclass's order
COUNTERS: tuple[tuple[str, int, int, int], ...] = (
    ("fortianalyzer", 1, 3, 1),
    ("sentinel", 2, 0, 2),
)
"""Per row: the source, hours ago, rejected, duplicates."""


def by_key(key: str) -> SeedSignal:
    return next(s for s in SIGNALS if s.key == key)


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_signals_{secrets.token_hex(4)}"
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
            AssignmentGroup(id="soc-l1", name="SOC L1", capability=Capability.DETECTION),
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(
                id="network-security",
                name="Network Security",
                capability=Capability.FIREWALL_POLICY,
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            GroupMember(group_id="soc-l2", user_id="rkeller"),
            GroupMember(group_id="soc-l2", user_id="skaufmann"),
            GroupMember(group_id="soc-l1", user_id="avogel"),
            GroupMember(group_id="network-security", user_id="msteiner"),
        ]
    )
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
                created_at=datetime(2026, 10, 27, 8, tzinfo=UTC),
            ),
            Ticket(
                id=CID_INCIDENT,
                type=TicketType.INCIDENT,
                title="Client list exported",
                state="in_progress",
                priority=Priority.MEDIUM,
                classification=Classification.CID,
                assignment_group_id="soc-l2",
                created_at=datetime(2026, 10, 20, 8, tzinfo=UTC),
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
        ]
    )
    await s.flush()
    s.add_all(
        Signal(
            id=uuid.UUID(sig.id),
            source_id=sig.source_id,
            external_id=sig.external_id,
            kind=sig.kind,
            severity=sig.severity,
            title=sig.title,
            observed_at=sig.received_at - timedelta(seconds=sig.lag_seconds),
            received_at=sig.received_at,
            entity_refs=list(sig.entity_refs),
            ticket_id=sig.ticket_id,
            disposition=sig.disposition,
            classification=sig.classification,
        )
        for sig in SIGNALS
    )
    hour = NOW.replace(minute=0)
    s.add_all(
        SignalIntakeCounter(
            source_id=source, bucket_start=hour - timedelta(hours=ago), rejected=r, duplicates=d
        )
        for source, ago, r, d in COUNTERS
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
    application.dependency_overrides[tickets_now] = lambda: caller.now
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http
