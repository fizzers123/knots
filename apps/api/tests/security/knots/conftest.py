"""KN-033: one invented bank world for the end-to-end security tests of the KNOTS surfaces.

A migrated throwaway database per test package; every test runs in one rolled-back
transaction. Demo rows go in as the owner, then ``SET LOCAL ROLE app_rw``, so every request
runs as a non-owner under row level security, with a savepoint per request (the pattern of
``tests/portal`` and ``tests/tickets``).

People (all invented): Jana Meier and Tim Meyer report to Daniel Roth, who reports to Hanna
Leiter; Paula Muster reports to Karl Boss; Nadia Ammann owns the Payments Hub; R. Huber
(approver) owns the Finance file service. Staff: L. Hofer (IAM analyst), A. Vogel (SOC L1),
R. Keller (SOC L2), P. Frei (SOC lead), A. Weber (auditor), four platform admins. ``eclaim``
is an employee whose IdP claim says ``cid``: the portal role alone never lifts clearance.
``adminemp`` is a platform admin with ``employee`` added, which never lifts the ban on
business data.

Work items of other people and of the SOC are seeded directly. Their ids and titles
(``MARKERS``) are the markers no employee (and no platform admin) may ever receive. Involvement
must never grant read: jmeier watches P. Muster's report (kept from an earlier stint) and was
mentioned on the SOC incident; tmeyer watches the request.
"""

import os
import secrets
import uuid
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

from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.identity.store import register_group
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.signals.routes import get_now as signals_now
from vibesoar_api.tickets.deps import get_now
from vibesoar_compliance.privacy.active import use_privacy
from vibesoar_compliance.privacy.compiler import compile_baseline
from vibesoar_contracts.enums import (
    Capability,
    Classification,
    EntityKind,
    Priority,
    Role,
    TicketType,
)
from vibesoar_contracts.identity import Directory
from vibesoar_contracts.inventory import Environment, ServiceCriticality
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    AssignmentGroup,
    AutomationRule,
    AutomationRun,
    Entity,
    GroupMember,
    Notification,
    OutboxEvent,
    Service,
    ServiceInstance,
    Signal,
    Ticket,
    TicketWatcher,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url

NOW = datetime(2026, 10, 30, 9, 0, tzinfo=UTC)

OTHERS_REPORT = "SEC-RPT-52001"
OTHERS_REPORT_TITLE = "Lost badge reported by P. Muster"
OTHERS_REQUEST = "ACC-REQ-52002"
OTHERS_REQUEST_TITLE = "Payments Hub: release payments for pmuster"
SOC_INCIDENT = "SEC-INC-52003"
SOC_INCIDENT_TITLE = "Phishing wave against Treasury desk"
SIGNAL_TITLE = "Reported mail from treasury-lookalike.example"
AUTOMATION = "kn033-isolate"
SIGNAL_ID = uuid.uuid5(uuid.NAMESPACE_URL, "kn033:signal")

MARKERS = (
    OTHERS_REPORT,
    OTHERS_REPORT_TITLE,
    OTHERS_REQUEST,
    OTHERS_REQUEST_TITLE,
    SOC_INCIDENT,
    SOC_INCIDENT_TITLE,
    SIGNAL_TITLE,
)


def person(
    user_id: str,
    name: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
    clearance: Classification = Classification.INTERNAL,
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=name,
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=clearance,
    )


E = Role.EMPLOYEE
PRINCIPALS: dict[str, Principal] = {
    "jmeier": person("jmeier", "Jana Meier", E),
    "tmeyer": person("tmeyer", "Tim Meyer", E),
    "droth": person("droth", "Daniel Roth", E),
    "hleiter": person("hleiter", "Hanna Leiter", E),
    "pmuster": person("pmuster", "Paula Muster", E),
    "kboss": person("kboss", "Karl Boss", E),
    "nammann": person("nammann", "Nadia Ammann", E),
    "eclaim": person("eclaim", "E. Claim", E, clearance=Classification.CID),
    "rhuber": person("rhuber", "R. Huber", Role.APPROVER, clearance=Classification.CONFIDENTIAL),
    "lhofer": person("lhofer", "L. Hofer", Role.ANALYST_L1, groups=("iam",)),
    "avogel": person("avogel", "A. Vogel", Role.ANALYST_L1, E, groups=("soc-l1",)),
    "rkeller": person(
        "rkeller", "R. Keller", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CID
    ),
    "pfrei": person(
        "pfrei", "P. Frei", Role.SOC_LEAD, groups=("soc-l1",), clearance=Classification.CID
    ),
    "aweber": person("aweber", "A. Weber", Role.AUDITOR, clearance=Classification.CID),
    "admin1": person("admin1", "Admin One", Role.PLATFORM_ADMIN, clearance=Classification.CID),
    "admin2": person("admin2", "Admin Two", Role.PLATFORM_ADMIN, clearance=Classification.CID),
    "admin3": person("admin3", "Admin Three", Role.PLATFORM_ADMIN, clearance=Classification.CID),
    "admin4": person("admin4", "Admin Four", Role.PLATFORM_ADMIN, clearance=Classification.CID),
    "adminemp": person(
        "adminemp", "Admin Employee", Role.PLATFORM_ADMIN, E, clearance=Classification.CID
    ),
}
EMPLOYEES = ("jmeier", "tmeyer", "droth", "nammann", "eclaim")
ADMINS = ("admin1", "adminemp")

MANAGERS = {
    "droth": "hleiter",
    "jmeier": "droth",
    "tmeyer": "droth",
    "pmuster": "kboss",
}


def server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="package")
def database_url() -> Iterator[str]:
    server = server_url()
    name = f"vibesoar_test_kn033_{secrets.token_hex(4)}"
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
    first = ("hleiter", "kboss", "droth")
    order = [*first, *[u for u in PRINCIPALS if u not in first]]
    for user_id in order:
        p = PRINCIPALS[user_id]
        s.add(
            User(
                id=user_id,
                display_name=p.display_name,
                roles=[r.value for r in p.roles],
                manager_id=MANAGERS.get(user_id),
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
        ]
    )
    await s.flush()
    s.add_all(
        [
            GroupMember(group_id="iam", user_id="lhofer"),
            GroupMember(group_id="soc-l1", user_id="avogel"),
            GroupMember(group_id="soc-l1", user_id="pfrei"),
            GroupMember(group_id="soc-l2", user_id="rkeller"),
            ServiceInstance(
                id="AT-1402",
                service_id="AA-1401",
                environment=Environment.TEST,
                name="Vendor portal TEST",
            ),
            Entity(
                id="zone:vendor-maintenance",
                kind=EntityKind.ZONE,
                display_name="Vendor-Maintenance",
                attributes={"classification": "internal"},
            ),
            Entity(
                id="service_instance:at-1402",
                kind=EntityKind.SERVICE_INSTANCE,
                display_name="Vendor portal TEST",
            ),
            Entity(id="user:pmuster", kind=EntityKind.USER, display_name="Paula Muster"),
            Ticket(
                id=OTHERS_REPORT,
                type=TicketType.SECURITY_REPORT,
                title=OTHERS_REPORT_TITLE,
                state="new",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="soc-l1",
                requester_id="pmuster",
                created_by="pmuster",
                source="portal",
                created_at=NOW - timedelta(days=1),
            ),
            Ticket(
                id=OTHERS_REQUEST,
                type=TicketType.ACCESS_REQUEST,
                title=OTHERS_REQUEST_TITLE,
                state="waiting_for_approval",
                priority=Priority.HIGH,
                classification=Classification.INTERNAL,
                assignment_group_id="iam",
                requester_id="pmuster",
                created_by="pmuster",
                requested_for_id="pmuster",
                source="portal",
                created_at=NOW - timedelta(days=2),
            ),
            Ticket(
                id=SOC_INCIDENT,
                type=TicketType.INCIDENT,
                title=SOC_INCIDENT_TITLE,
                state="in_progress",
                priority=Priority.HIGH,
                classification=Classification.INTERNAL,
                assignment_group_id="soc-l1",
                assignee_id="avogel",
                requester_id="avogel",
                created_by="avogel",
                created_at=NOW - timedelta(hours=5),
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            TicketWatcher(ticket_id=OTHERS_REPORT, user_id="jmeier"),
            TicketWatcher(ticket_id=OTHERS_REQUEST, user_id="tmeyer"),
            TicketWatcher(ticket_id=SOC_INCIDENT, user_id="admin1"),
            Notification(
                user_id="jmeier", kind="mention", ticket_id=SOC_INCIDENT, actor_id="avogel"
            ),
            Notification(
                user_id="admin1", kind="mention", ticket_id=SOC_INCIDENT, actor_id="avogel"
            ),
            Signal(
                id=SIGNAL_ID,
                source_id="report-phishing",
                external_id="rpt-kn033",
                kind=SignalKind.REPORTED_MAIL,
                severity=SignalSeverity.MEDIUM,
                title=SIGNAL_TITLE,
                observed_at=NOW - timedelta(hours=1, minutes=1),
                received_at=NOW - timedelta(hours=1),
                entity_refs=["user:pmuster"],
                ticket_id=OTHERS_REPORT,
                disposition=SignalDisposition.CORRELATED,
                classification=Classification.INTERNAL,
            ),
            AutomationRule(
                id=AUTOMATION,
                name="Isolate on critical EDR alert",
                trigger={"kind": "ticket_created", "ticketTypes": ["incident"]},
                conditions=[],
                playbook_id="isolate-device",
                requires_approval=True,
                max_risk_class="high",
            ),
        ]
    )
    await s.flush()
    s.add(
        AutomationRun(
            rule_id=AUTOMATION,
            triggered_at=NOW - timedelta(minutes=30),
            trigger_ref=f"ticket.created:{SOC_INCIDENT}",
            ticket_id=SOC_INCIDENT,
            status="skipped",
            message="conditions_not_met",
        )
    )
    await register_group(
        s,
        group_id="gg-zh-client-advisory",
        display_name="GG-ZH-Client-Advisory",
        directory=Directory.ACTIVE_DIRECTORY,
        owner_id="rhuber",
        technical_owner_group_id="iam",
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
    principal: Principal = field(default_factory=lambda: PRINCIPALS["jmeier"])
    now: datetime = NOW

    def use(self, name: str) -> None:
        self.principal = PRINCIPALS[name]


@pytest.fixture
def caller() -> Caller:
    return Caller()


@pytest.fixture(autouse=True)
def privacy_loaded() -> Iterator[None]:
    """The shipped ``privacy`` baseline, as after the first start: the breach routes
    (AN-013) answer from their handlers and are swept like every other route, instead of
    503 ``privacy_config_unavailable`` for a process without the domain."""
    with use_privacy(compile_baseline()):
        yield


@pytest.fixture
def app(session: AsyncSession, caller: Caller, tmp_path: Path) -> FastAPI:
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
    application.dependency_overrides[signals_now] = lambda: caller.now
    empty_flow_repository = tmp_path
    application.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(
        repository=empty_flow_repository
    )
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


async def as_system[T](session: AsyncSession, statement: Select[T]) -> list[T]:
    """Read like a system writer (every row), then drop system scope again."""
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
    [count] = await as_system(session, select(func.count()).select_from(OutboxEvent))
    return int(count)


async def outbox_since(session: AsyncSession, count: int) -> list[OutboxEvent]:
    return await as_system(session, select(OutboxEvent).order_by(OutboxEvent.id).offset(count))
