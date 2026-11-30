"""KN-016 test world: a throwaway database per test session (pattern of the tickets tests).

The same file is in each KN-016 test folder (``reports``, ``advisories``, ``findings``,
``exceptions``, ``shifts``): test packages cannot import each other. Each test runs in one
transaction that is rolled back afterwards. Rows are inserted as the database owner, then
the transaction switches to ``SET LOCAL ROLE app_rw``, so every request runs under row
level security like in production. Each request gets its own savepoint.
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
from sqlalchemy import Select, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_audit.writer import append_all
from vibesoar_contracts.enums import (
    Capability,
    Classification,
    EdgeKind,
    EntityKind,
    Priority,
    Role,
    TicketType,
)
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_contracts.ticket_details import FindingSource
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActivityEntry,
    AssignmentGroup,
    AuditRecord,
    Edge,
    Entity,
    ExceptionDetailsRow,
    FindingDetailsRow,
    GroupMember,
    OutboxEvent,
    Service,
    ServiceInstance,
    Signal,
    Ticket,
    TicketSlaClock,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url

NOW = datetime(2026, 10, 30, 17, 0, tzinfo=UTC)

REPORT = "SEC-RPT-48300"
NEW_REPORT = "SEC-RPT-48301"
INCIDENT = "SEC-INC-48213"
RESOLVED_INCIDENT = "SEC-INC-48200"
CID_INCIDENT = "SEC-INC-47702"
ADVISORY = "SEC-ADV-48400"
FINDING = "SEC-FND-48500"
EXCEPTION = "SEC-EXC-48600"
VULN = "SEC-VUL-48700"
SLA_TICKET = "SEC-HUN-48800"
LAPTOP = "device:laptop-zh-0412"
FILE_SERVER = "device:fs-zh01"
HIDDEN_HOST = "device:hr-zh-01"
SIGNAL_ID = uuid.UUID("0b6f6c8e-5d0a-4a52-9a3e-2b5f3f2b9a11")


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
    "lmeier": make_principal("lmeier", Role.ANALYST_L1, groups=("soc-l1",)),
    "nbaumann": make_principal("nbaumann", Role.ANALYST_L1, groups=("soc-l1",)),
    "rkeller": make_principal(
        "rkeller", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
    ),
    "skaufmann": make_principal(
        "skaufmann", Role.INCIDENT_RESPONDER, groups=("soc-l2",), clearance=Classification.CID
    ),
    "pfrei": make_principal(
        "pfrei", Role.SOC_LEAD, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
    ),
    "mlead": make_principal(
        "mlead", Role.SOC_LEAD, groups=("soc-l1",), clearance=Classification.CONFIDENTIAL
    ),
    "agrc": make_principal("agrc", Role.ANALYST_L2, groups=("grc", "vuln-mgmt")),
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "rhuber": make_principal("rhuber", Role.APPROVER),
    "jmeier": make_principal("jmeier", Role.EMPLOYEE),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN),
}

MEMBERS = {
    "soc-l1": ("lmeier", "nbaumann", "mlead"),
    "soc-l2": ("rkeller", "skaufmann", "pfrei"),
    "grc": ("agrc",),
    "vuln-mgmt": ("rkeller", "agrc"),
}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_kn016_{secrets.token_hex(4)}"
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


def _ticket(
    ticket_id: str,
    ticket_type: TicketType,
    state: str,
    group: str,
    *,
    priority: Priority = Priority.MEDIUM,
    classification: Classification = Classification.INTERNAL,
    title: str = "Fixture work item",
    description_md: str = "",
    requester_id: str | None = None,
    created_at: datetime | None = None,
) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=ticket_type,
        title=title,
        description_md=description_md,
        state=state,
        priority=priority,
        classification=classification,
        cid_fields=["descriptionMd"] if classification is Classification.CID else [],
        assignment_group_id=group,
        requester_id=requester_id,
        created_by=requester_id,
        created_at=created_at or datetime(2026, 10, 20, 8, tzinfo=UTC),
    )


async def _seed(s: AsyncSession) -> None:
    s.add_all(User(id=u, display_name=u.capitalize()) for u in PRINCIPALS)
    s.add(User(id="former", display_name="Former Staff", active=False))
    s.add_all(
        [
            AssignmentGroup(id="soc-l1", name="SOC L1", capability=Capability.DETECTION),
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(id="grc", name="GRC", capability=Capability.TICKETING),
            AssignmentGroup(
                id="vuln-mgmt", name="Vulnerability Mgmt", capability=Capability.DETECTION
            ),
        ]
    )
    await s.flush()
    s.add_all(GroupMember(group_id=g, user_id=u) for g, users in MEMBERS.items() for u in users)
    requested = datetime(2026, 4, 1, 8, tzinfo=UTC)
    s.add_all(
        [
            _ticket(
                REPORT,
                TicketType.SECURITY_REPORT,
                "triage",
                "soc-l1",
                title="Invoice mail with a ZIP attachment",
                requester_id="jmeier",
            ),
            _ticket(NEW_REPORT, TicketType.SECURITY_REPORT, "new", "soc-l1", requester_id="jmeier"),
            _ticket(
                INCIDENT,
                TicketType.INCIDENT,
                "contained",
                "soc-l1",
                priority=Priority.HIGH,
                title="Credential stealer on LAPTOP-ZH-0412",
            ),
            _ticket(RESOLVED_INCIDENT, TicketType.INCIDENT, "resolved", "soc-l1"),
            _ticket(
                CID_INCIDENT,
                TicketType.INCIDENT,
                "in_progress",
                "soc-l2",
                priority=Priority.CRITICAL,
                classification=Classification.CID,
                description_md="Client Example Muster, account 0000-0000.",
            ),
            _ticket(
                ADVISORY,
                TicketType.THREAT_ADVISORY,
                "assessing",
                "soc-l2",
                title="7-Zip mark-of-the-web bypass exploited",
                description_md="Affected: product:7-zip < 24.09 and CVE-2025-0411.",
            ),
            _ticket(FINDING, TicketType.FINDING, "open", "grc", title="PAM sessions not reviewed"),
            _ticket(
                EXCEPTION,
                TicketType.SECURITY_EXCEPTION,
                "active",
                "grc",
                title="Legacy server in Payments Hub TEST",
                created_at=requested,
            ),
            _ticket(
                VULN, TicketType.VULNERABILITY, "resolved", "vuln-mgmt", title="7-Zip outdated"
            ),
            _ticket(SLA_TICKET, TicketType.THREAT_HUNT, "in_progress", "soc-l2"),
            Service(
                id="AA-1042",
                name="Finance file service",
                criticality=ServiceCriticality.TIER1,
                data_classification=Classification.CONFIDENTIAL,
                owner_id="pfrei",
                business_unit="Finance",
            ),
            Service(
                id="AA-1100",
                name="Workplace",
                criticality=ServiceCriticality.TIER2,
                data_classification=Classification.INTERNAL,
                owner_id="rkeller",
                business_unit="IT",
            ),
            Entity(
                id=LAPTOP,
                kind=EntityKind.DEVICE,
                display_name="LAPTOP-ZH-0412",
                attributes={
                    "os": "Windows 11",
                    "osVersion": "10.0.22631",
                    "software": [{"name": "7-Zip", "version": "24.09"}],
                    "serviceInstanceId": "AT-1101",
                },
            ),
            Entity(
                id=FILE_SERVER,
                kind=EntityKind.DEVICE,
                display_name="FS-ZH01",
                attributes={
                    "os": "Windows Server 2022",
                    "osVersion": "10.0.20348",
                    "software": {"7-Zip": "23.01"},
                    "serviceInstanceId": "AT-1043",
                },
            ),
            Entity(
                id=HIDDEN_HOST,
                kind=EntityKind.DEVICE,
                display_name="HR-ZH-01",
                attributes={
                    "classification": "cid",
                    "software": [{"name": "7-Zip", "version": "22.00"}],
                },
            ),
            Entity(
                id="vulnerability:cve-2025-0411",
                kind=EntityKind.VULNERABILITY,
                display_name="CVE-2025-0411",
            ),
            Entity(
                id="service:aa-1100",
                kind=EntityKind.SERVICE,
                display_name="Workplace",
                attributes={"tags": ["workplace"]},
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            ServiceInstance(
                id="AT-1043", service_id="AA-1042", environment=Environment.PROD, name="FS PROD"
            ),
            ServiceInstance(
                id="AT-1101", service_id="AA-1100", environment=Environment.PROD, name="WP PROD"
            ),
            Edge(
                from_id=LAPTOP, to_id="vulnerability:cve-2025-0411", kind=EdgeKind.HAS_VULNERABILITY
            ),
            Signal(
                id=SIGNAL_ID,
                source_id="report-phishing",
                external_id="msg-0001",
                kind=SignalKind.REPORTED_MAIL,
                severity=SignalSeverity.MEDIUM,
                title="Reported mail: Invoice 2026-10",
                observed_at=datetime(2026, 10, 30, 7, tzinfo=UTC),
                received_at=datetime(2026, 10, 30, 7, 1, tzinfo=UTC),
                ticket_id=REPORT,
                disposition=SignalDisposition.CORRELATED,
            ),
            FindingDetailsRow(
                ticket_id=FINDING,
                source=FindingSource.INTERNAL_AUDIT,
                reference="IA-2026-14",
                remediation_owner_id="agrc",
                due_at=datetime(2026, 12, 31, tzinfo=UTC),
                evidence_refs=[],
            ),
            ExceptionDetailsRow(
                ticket_id=EXCEPTION,
                risk_owner_id="pfrei",
                risk_statement="Legacy server cannot be patched before migration.",
                compensating_controls=[{"description": "Isolated network zone"}],
                requested_at=requested,
                approved_at=requested,
                expires_at=datetime(2026, 11, 20, tzinfo=UTC),
                reminder_at=datetime(2026, 11, 20, tzinfo=UTC) - timedelta(days=30),
                covered_ticket_ids=[VULN],
            ),
            TicketSlaClock(
                ticket_id=SLA_TICKET, name="resolution", due_at=NOW + timedelta(hours=2)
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

    principal: Principal = field(default_factory=lambda: PRINCIPALS["lmeier"])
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


async def _system[T](session: AsyncSession, statement: Select[T]) -> list[T]:
    """Read like a system writer (RLS since 0010), then drop system scope again."""
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
    try:
        return list(await session.scalars(statement))
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
        await session.execute(
            text("SELECT set_config('vibesoar.max_classification', 'internal', true)")
        )


async def outbox_count(session: AsyncSession) -> int:
    [count] = await _system(session, select(func.count()).select_from(OutboxEvent))
    return int(count)


async def outbox_since(session: AsyncSession, count: int) -> list[OutboxEvent]:
    """Events added after the first ``count`` rows."""
    return await _system(session, select(OutboxEvent).order_by(OutboxEvent.id).offset(count))


async def system_ticket(session: AsyncSession, ticket_id: str) -> Ticket:
    [row] = await _system(
        session,
        select(Ticket).where(Ticket.id == ticket_id).execution_options(populate_existing=True),
    )
    return row


async def assert_one_entry_and_record_each(
    session: AsyncSession, events: list[OutboxEvent]
) -> None:
    """Run the real activity consumer and audit writer, then check each event: one audit
    record, and one activity entry when it is about a ticket."""
    assert await process_pending(session, limit=1000) >= len(events)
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
        expected = 1 if event.aggregate_type == "ticket" else 0
        assert (event.event_type, entries, records) == (event.event_type, expected, 1)
