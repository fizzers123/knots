"""A throwaway database per test session (pattern of ``tests/tickets/conftest.py``).

Each test runs in one rolled-back transaction: demo rows go in as the database owner,
then ``SET LOCAL ROLE app_rw`` so every request runs as a non-owner under row level
security, with a savepoint per request.

People (all invented): Jana Meier and Tim Meyer report to Daniel Roth, who reports to
Hanna Leiter; Nadia Ammann owns the Payments Hub (data classified ``cid``); R. Huber
(approver) owns the Finance file service and its groups and the Vendor portal. Paula
Muster reports to Karl Boss, who has no manager.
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

from vibesoar_api.identity.store import register_group, seed_membership
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_contracts.decisions import (
    AssessmentRecord,
    DecisionInput,
    DecisionStatus,
    FallbackReason,
    Verdict,
)
from vibesoar_contracts.enums import (
    Capability,
    Classification,
    EntityKind,
    Priority,
    RiskClass,
    Role,
    TicketType,
)
from vibesoar_contracts.flows import DecisionPoint
from vibesoar_contracts.identity import Directory
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    AssignmentGroup,
    Decision,
    Entity,
    GroupMember,
    OutboxEvent,
    Service,
    ServiceInstance,
    SlaPolicy,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_worker.identity.decision_spec import jml_default, sod_default

NOW = datetime(2026, 10, 30, 9, 0, tzinfo=UTC)
OLD_REQUEST = "ACC-REQ-27760"
OTHERS_REPORT = "SEC-RPT-40001"
ANALYST_INCIDENT = "SEC-INC-40002"


def employee(user_id: str, name: str, *extra: Role, groups: tuple[str, ...] = ()) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=name,
        roles=frozenset({Role.EMPLOYEE, *extra}),
        group_ids=frozenset(groups),
        max_classification=Classification.CONFIDENTIAL if extra else Classification.INTERNAL,
    )


PRINCIPALS: dict[str, Principal] = {
    "jmeier": employee("jmeier", "Jana Meier"),
    "tmeyer": employee("tmeyer", "Tim Meyer"),
    "droth": employee("droth", "Daniel Roth"),
    "nammann": employee("nammann", "Nadia Ammann"),
    "pmuster": employee("pmuster", "Paula Muster"),
    "kboss": employee("kboss", "Karl Boss"),
    "hleiter": employee("hleiter", "Hanna Leiter"),
    "avogel": employee("avogel", "A. Vogel", Role.ANALYST_L1, groups=("soc-l1",)),
    "admin1": Principal(
        user_id="admin1",
        display_name="Platform Admin",
        roles=frozenset({Role.PLATFORM_ADMIN}),
        max_classification=Classification.CID,
    ),
    "lhofer": Principal(
        user_id="lhofer",
        display_name="L. Hofer",
        roles=frozenset({Role.ANALYST_L1}),
        group_ids=frozenset({"iam"}),
        max_classification=Classification.INTERNAL,
    ),
    "rhuber": Principal(
        user_id="rhuber",
        display_name="R. Huber",
        roles=frozenset({Role.APPROVER}),
        group_ids=frozenset({"finance"}),
        max_classification=Classification.CONFIDENTIAL,
    ),
    "rkeller": Principal(
        user_id="rkeller",
        display_name="R. Keller",
        roles=frozenset({Role.ANALYST_L2}),
        group_ids=frozenset({"soc-l2"}),
        max_classification=Classification.CONFIDENTIAL,
    ),
}

USERS: tuple[tuple[str, str, tuple[Role, ...], str | None], ...] = (
    ("hleiter", "Hanna Leiter", (Role.EMPLOYEE,), None),
    ("droth", "Daniel Roth", (Role.EMPLOYEE,), "hleiter"),
    ("kboss", "Karl Boss", (Role.EMPLOYEE,), None),
    ("jmeier", "Jana Meier", (Role.EMPLOYEE,), "droth"),
    ("tmeyer", "Tim Meyer", (Role.EMPLOYEE,), "droth"),
    ("nammann", "Nadia Ammann", (Role.EMPLOYEE,), None),
    ("pmuster", "Paula Muster", (Role.EMPLOYEE,), "kboss"),
    ("rhuber", "R. Huber", (Role.APPROVER,), None),
    ("avogel", "A. Vogel", (Role.ANALYST_L1, Role.EMPLOYEE), None),
    ("rkeller", "R. Keller", (Role.ANALYST_L2,), None),
    ("lhofer", "L. Hofer", (Role.ANALYST_L1,), None),
    ("former", "Former Staff", (Role.EMPLOYEE,), "droth"),
)


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_portal_{secrets.token_hex(4)}"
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
    for user_id, name, roles, manager in USERS:
        s.add(
            User(
                id=user_id,
                display_name=name,
                roles=[r.value for r in roles],
                manager_id=manager,
                active=user_id != "former",
            )
        )
        await s.flush()
    s.add_all(
        [
            AssignmentGroup(id="soc-l1", name="SOC L1", capability=Capability.DETECTION),
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(
                id="network-security",
                name="Network Security",
                capability=Capability.FIREWALL_POLICY,
            ),
            AssignmentGroup(
                id="iam", name="Identity & Access Management", capability=Capability.IDENTITY
            ),
            SlaPolicy(
                id="incident-medium",
                name="Incident medium",
                priority=Priority.MEDIUM,
                targets={"containment": 240},
            ),
            SlaPolicy(
                id="request-medium",
                name="Requests medium",
                priority=Priority.MEDIUM,
                targets={"resolution": {"minutes": 7200, "businessHours": True}},
            ),
            SlaPolicy(
                id="request-high",
                name="Requests high",
                priority=Priority.HIGH,
                targets={"resolution": {"minutes": 2880, "businessHours": True}},
            ),
            Service(
                id="AA-1301",
                name="Payments Hub",
                criticality=ServiceCriticality.TIER0,
                data_classification=Classification.CID,
                owner_id="nammann",
                business_unit="Operations",
            ),
            Service(
                id="AA-1401",
                name="Vendor portal",
                criticality=ServiceCriticality.TIER3,
                data_classification=Classification.INTERNAL,
                owner_id="rhuber",
                business_unit="Procurement",
            ),
            Service(
                id="AA-1107",
                name="Finance file service",
                criticality=ServiceCriticality.TIER1,
                data_classification=Classification.CONFIDENTIAL,
                owner_id="rhuber",
                business_unit="Finance",
            ),
        ]
    )
    await s.flush()
    s.add(GroupMember(group_id="soc-l1", user_id="avogel"))
    s.add(GroupMember(group_id="iam", user_id="lhofer"))
    s.add_all(
        [
            ServiceInstance(
                id="AT-1302",
                service_id="AA-1301",
                environment=Environment.TEST,
                name="Payments Hub TEST",
            ),
            ServiceInstance(
                id="AT-1402",
                service_id="AA-1401",
                environment=Environment.TEST,
                name="Vendor portal TEST",
            ),
            ServiceInstance(
                id="AT-1108",
                service_id="AA-1107",
                environment=Environment.PROD,
                name="Finance file service PROD",
            ),
            Entity(
                id="service_instance:at-1302",
                kind=EntityKind.SERVICE_INSTANCE,
                display_name="Payments Hub TEST",
                attributes={"classification": "internal"},
            ),
            Entity(
                id="service_instance:at-1402",
                kind=EntityKind.SERVICE_INSTANCE,
                display_name="Vendor portal TEST",
            ),
            Entity(
                id="zone:vendor-maintenance",
                kind=EntityKind.ZONE,
                display_name="Vendor-Maintenance",
                attributes={"classification": "internal"},
            ),
            Entity(
                id="zone:office-clients",
                kind=EntityKind.ZONE,
                display_name="Office-Clients",
            ),
            Entity(
                id="zone:restricted-vault",
                kind=EntityKind.ZONE,
                display_name="Restricted vault",
                attributes={"classification": "confidential"},
            ),
            Entity(
                id="device:fs-zh01",
                kind=EntityKind.DEVICE,
                display_name="FS-ZH01",
                attributes={"serviceInstanceId": "AT-1108"},
            ),
            Entity(
                id="device:vp-test-01",
                kind=EntityKind.DEVICE,
                display_name="VP-TEST-01",
                attributes={"serviceInstanceId": "AT-1402"},
            ),
            Entity(id="user:jmeier", kind=EntityKind.USER, display_name="Jana Meier"),
            Entity(
                id="device:laptop-zh-0412",
                kind=EntityKind.DEVICE,
                display_name="LAPTOP-ZH-0412",
            ),
            Ticket(
                id=OLD_REQUEST,
                type=TicketType.ACCESS_REQUEST,
                title="Client advisory access",
                state="closed",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="iam",
                requester_id="jmeier",
                created_by="jmeier",
                created_at=datetime(2025, 2, 1, 8, tzinfo=UTC),
            ),
            Ticket(
                id=OTHERS_REPORT,
                type=TicketType.SECURITY_REPORT,
                title="Lost badge reported by P. Muster",
                state="new",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="soc-l1",
                requester_id="pmuster",
                created_by="pmuster",
                source="portal",
                created_at=datetime(2026, 10, 29, 8, tzinfo=UTC),
            ),
            Ticket(
                id=ANALYST_INCIDENT,
                type=TicketType.INCIDENT,
                title="Phishing wave",
                state="new",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="soc-l1",
                requester_id="avogel",
                created_by="avogel",
                created_at=datetime(2026, 10, 29, 9, tzinfo=UTC),
            ),
        ]
    )
    await s.flush()
    registered = {}
    for group_id, name, owner in (
        ("gg-zh-finance", "GG-ZH-Finance", "rhuber"),
        ("gg-zh-client-advisory", "GG-ZH-Client-Advisory", "rhuber"),
        ("gg-zh-office-users", "GG-ZH-Office-Users", None),
    ):
        registered[group_id] = await register_group(
            s,
            group_id=group_id,
            display_name=name,
            directory=Directory.ACTIVE_DIRECTORY,
            owner_id=owner,
            technical_owner_group_id="iam",
        )
    await seed_membership(
        s,
        user_id="jmeier",
        group=registered["gg-zh-client-advisory"],
        request_ticket_id=OLD_REQUEST,
        reason="Client advisory work.",
        now=datetime(2025, 2, 1, 8, tzinfo=UTC),
    )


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
    principal: Principal = field(default_factory=lambda: PRINCIPALS["jmeier"])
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


async def as_system[T](session: AsyncSession, statement: Select[T]) -> list[T]:
    """Read like a system writer (outbox, every row), then drop system scope again."""
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
    try:
        return list(await session.scalars(statement))
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def outbox_count(session: AsyncSession) -> int:
    [count] = await as_system(session, select(func.count()).select_from(OutboxEvent))
    return int(count)


async def outbox_since(session: AsyncSession, count: int) -> list[OutboxEvent]:
    return await as_system(session, select(OutboxEvent).order_by(OutboxEvent.id).offset(count))


async def assess(
    session: AsyncSession,
    *,
    point: DecisionPoint = DecisionPoint.IDENTITY_SOD,
    fallback: FallbackReason | None = None,
) -> int:
    """Decide every pending decision of ``point`` as the worker would: with the shipped
    flow's rule (the KNOTS default of ``vibesoar_worker.identity.decision_spec``, which
    the flow's parameters reproduce) as ``simple-sod`` v1, or fail closed with
    ``fallback``. Returns how many were decided."""
    rows = list(
        await session.scalars(
            select(Decision).where(
                Decision.point == point, Decision.status == DecisionStatus.PENDING
            )
        )
    )
    for row in rows:
        item = DecisionInput.model_validate(
            {
                "id": str(row.id),
                "point": row.point.value,
                "subject": row.subject,
                "context": (row.input or {}).get("context", {}),
                "requestedAt": row.requested_at.isoformat(),
            }
        )
        if fallback is None:
            rule = sod_default if point is DecisionPoint.IDENTITY_SOD else jml_default
            record = rule(item)
            row.status = DecisionStatus.DECIDED
            row.flow_id = "simple-sod" if point is DecisionPoint.IDENTITY_SOD else "simple-jml"
            row.flow_version, row.commit_sha = 1, "5" * 40
        else:
            record = AssessmentRecord(
                subject=row.subject, verdict=Verdict.UNKNOWN, risk_class=RiskClass.HIGH
            )
            row.status, row.fallback_reason = DecisionStatus.FALLBACK, fallback
        row.record = record.model_dump(mode="json", by_alias=True)
        row.input = None
        row.decided_at = max(NOW, row.requested_at)
    await session.flush()
    return len(rows)
