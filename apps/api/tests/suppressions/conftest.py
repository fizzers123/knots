"""FT-030 test world: a throwaway database per test session (the KN-016 pattern).

Each test runs in one transaction that is rolled back afterwards. Rows are seeded as the
database owner, then the transaction switches to ``SET LOCAL ROLE app_rw``; the service
runs under the caller's row level security (:func:`as_person`) or as KNOTS' system writer
(:func:`as_system`), like in production. Database tests: the merge queue proves them.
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
from sqlalchemy import func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.authz.rls import apply_row_security
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.suppressions.routes import get_guardrails
from vibesoar_api.suppressions.service import GuardrailsInForce
from vibesoar_api.tickets.deps import get_now
from vibesoar_audit.writer import append_all
from vibesoar_contracts.enums import Capability, Classification, EntityKind, Priority, Role
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActivityEntry,
    AssignmentGroup,
    AuditRecord,
    Entity,
    GroupMember,
    OutboxEvent,
    Service,
    ServiceInstance,
    Ticket,
    User,
)
from vibesoar_db.rls import apply_system_scope
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.config.detection.compiler import compile_baseline

NOW = datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
HOME = "SEC-PRB-48990"
CID_HOME = "SEC-INC-48991"
FIREWALL = "FW-REQ-48992"
DC = "device:dc-zh-01"
DC_IP = "ip:198.51.100.100"
"""DC-ZH-01's inventory address (``attributes.ipAddress``, FT-090)."""
PRINTER = "device:prt-zh-01"


def principal(
    user_id: str,
    *roles: Role,
    clearance: Classification = Classification.CONFIDENTIAL,
    groups: frozenset[str] = frozenset({"soc-l1"}),
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset(roles),
        group_ids=groups,
        max_classification=clearance,
    )


AVOGEL = principal("avogel", Role.ANALYST_L1)
RKELLER = principal("rkeller", Role.ANALYST_L2, clearance=Classification.CID)
AWEBER = principal("aweber", Role.AUDITOR, clearance=Classification.CID)
LFISCHER = principal("lfischer", Role.ANALYST_L2)
KZIMMERMANN = principal(
    "kzimmermann", Role.SOC_LEAD, clearance=Classification.CID, groups=frozenset({"soc-leads"})
)
"""As in the realm (FT-092, ADR 0025 Q1): K. Zimmermann's only team is ``soc-leads``
(capability orchestration), the ``detection`` owner team."""
PFREI = principal(
    "pfrei", Role.SOC_LEAD, clearance=Classification.CID, groups=frozenset({"soc-l1", "soc-leads"})
)
"""As in the realm: P. Frei is in a detection team and in ``soc-leads``."""
LWOLF = principal("lwolf", Role.SOC_LEAD, clearance=Classification.CID)
"""As in the realm: L. Wolf is a SOC lead of a detection team only, outside the owner team."""
MBRUNNER = principal("mbrunner", Role.INCIDENT_RESPONDER, clearance=Classification.CID)
PEOPLE = {
    p.user_id: p for p in (AVOGEL, RKELLER, AWEBER, LFISCHER, KZIMMERMANN, PFREI, LWOLF, MBRUNNER)
}
V1 = GuardrailsInForce(compile_baseline().guardrails, 1)


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_ft030_{secrets.token_hex(4)}"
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


def _ticket(ticket_id: str, ticket_type: str, state: str, classification: str) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=ticket_type,
        title="Fixture work item",
        description_md="",
        state=state,
        priority=Priority.LOW,
        classification=classification,
        cid_fields=["descriptionMd"] if classification == "cid" else [],
        assignment_group_id="soc-l1",
        created_at=datetime(2026, 11, 19, 8, tzinfo=UTC),
    )


async def _seed(s: AsyncSession) -> None:
    s.add_all(
        User(id=p.user_id, display_name=p.display_name, roles=sorted(r.value for r in p.roles))
        for p in PEOPLE.values()
    )
    s.add(AssignmentGroup(id="soc-l1", name="SOC L1", capability=Capability.DETECTION))
    s.add(AssignmentGroup(id="soc-leads", name="SOC Leads", capability=Capability.ORCHESTRATION))
    await s.flush()
    s.add_all(
        GroupMember(group_id="soc-l1", user_id=u)
        for u in ("avogel", "rkeller", "lfischer", "pfrei", "lwolf", "mbrunner")
    )
    s.add_all(GroupMember(group_id="soc-leads", user_id=u) for u in ("kzimmermann", "pfrei"))
    s.add_all(
        [
            _ticket(HOME, "problem", "open", "confidential"),
            _ticket(CID_HOME, "incident", "in_progress", "cid"),
            _ticket(FIREWALL, "firewall_request", "open", "internal"),
            Service(
                id="AA-1250",
                name="Identity and Directory Services",
                criticality=ServiceCriticality.TIER0,
                data_classification=Classification.CONFIDENTIAL,
                owner_id="rkeller",
                business_unit="IT",
            ),
        ]
    )
    await s.flush()
    s.add(
        ServiceInstance(
            id="AT-1250", service_id="AA-1250", environment=Environment.PROD, name="PROD"
        )
    )
    s.add_all(
        [
            Entity(
                id=DC,
                kind=EntityKind.DEVICE,
                display_name="DC-ZH-01",
                attributes={"serviceInstanceId": "AT-1250", "ipAddress": "198.51.100.100"},
            ),
            Entity(id=PRINTER, kind=EntityKind.DEVICE, display_name="PRT-ZH-01"),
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


async def as_person(session: AsyncSession, who: Principal) -> None:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    await apply_row_security(session, who)


async def as_system(session: AsyncSession) -> None:
    await apply_system_scope(session)


async def events(session: AsyncSession) -> list[OutboxEvent]:
    await as_system(session)
    return list(await session.scalars(select(OutboxEvent).order_by(OutboxEvent.id)))


async def assert_one_entry_and_record_each(session: AsyncSession, found: list[OutboxEvent]) -> None:
    """Run the real activity consumer and audit writer: one audit record and one activity
    entry (a system note on the creating ticket) per event."""
    await as_system(session)
    assert await process_pending(session, limit=1000) >= len(found)
    await session.run_sync(lambda s: append_all(s))
    for event in found:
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
        assert (event.event_type, entries, records) == (event.event_type, 1, 1)


@dataclass
class Caller:
    """Who calls and when. Tests switch with ``caller.use("rkeller")``."""

    principal: Principal = field(default_factory=lambda: AVOGEL)
    now: datetime = NOW
    guardrails: GuardrailsInForce = field(default_factory=lambda: V1)

    def use(self, name: str) -> None:
        self.principal = PEOPLE[name]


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
    application.dependency_overrides[get_guardrails] = lambda: caller.guardrails
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http
