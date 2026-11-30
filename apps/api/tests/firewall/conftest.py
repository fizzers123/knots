"""A throwaway database per test session (pattern of ``packages/db/tests/conftest.py``).

Demo rows are inserted as the database owner, then the transaction switches to
``SET LOCAL ROLE app_rw`` so every request runs as a non-owner and row level security
applies. Each request gets its own savepoint. The firewall is the FortiGate mock
registered in an SDK ``ConnectorRegistry``.
"""

import copy
import dataclasses
import os
import secrets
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

from vibesoar_api.firewall import FirewallGateway, get_firewall_gateway
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connectors_mock import demo
from vibesoar_connectors_mock.fortigate import FortiGateMock
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.enums import Capability, Classification, Priority, Role, TicketType
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    AssignmentGroup,
    GroupMember,
    OutboxEvent,
    SlaPolicy,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url

NOW = datetime(2026, 10, 30, 9, 0, tzinfo=UTC)
INCIDENT = demo.INCIDENT_TICKET_ID
FW_REQ = demo.FIREWALL_REQUEST_ID
RULE_88 = demo.RULE_88
FINANCE_CLIENT_IP = "192.0.2.130"
FINANCE_CLIENTS = {"name": "Finance-Clients-Net", "network": "192.0.2.128/28"}


def make_principal(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
    clearance: Classification = Classification.CONFIDENTIAL,
    stepped_up: bool = False,
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=clearance,
        step_up_at=datetime.now(UTC) if stepped_up else None,
    )


SOC_ANALYST = make_principal("rkeller", Role.ANALYST_L2, groups=("soc-l2",))
"""The SOC analyst working SEC-INC-48213; proposes the change."""
SOC_ANALYST_AS_APPROVER = make_principal(
    "rkeller",
    Role.ANALYST_L2,
    Role.APPROVER,
    groups=("soc-l2", "network-security"),
    stepped_up=True,
)
"""The same person, also holding the approver role and sitting in Network Security."""
RULE_88_BUSINESS_OWNER = make_principal("rhuber", Role.APPROVER, groups=("finance",))
"""The business owner of rule #88 (Finance)."""
NETWORK_SECURITY_APPROVER = make_principal("pfrei", Role.APPROVER, groups=("network-security",))
"""The approver of the Network Security group."""
FIREWALL_ENGINEER = make_principal(
    "msteiner", Role.ANALYST_L2, groups=("network-security",), stepped_up=True
)
"""The firewall engineer: submits, pushes and verifies."""
NETWORK_SECURITY_L1 = make_principal("lmeier", Role.ANALYST_L1, groups=("network-security",))
"""Network Security L1: may import, not push high-risk changes."""

PRINCIPALS: dict[str, Principal] = {
    "rkeller": SOC_ANALYST,
    "rkeller-approver": SOC_ANALYST_AS_APPROVER,
    "rhuber": RULE_88_BUSINESS_OWNER,
    "pfrei": NETWORK_SECURITY_APPROVER,
    "msteiner": FIREWALL_ENGINEER,
    "msteiner-no-mfa": make_principal("msteiner", Role.ANALYST_L2, groups=("network-security",)),
    "lmeier": NETWORK_SECURITY_L1,
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN, clearance=Classification.CID),
    "internal-only": make_principal(
        "jmeier", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.INTERNAL
    ),
}


@pytest.fixture(autouse=True)
def _fresh_step_up() -> None:
    """Every stepped-up principal stepped up just now, per test. The timestamps above are
    taken at import, so a slow run (a merge check under load) let them pass the 5-minute
    step-up window before these tests ran, and they failed with ``step_up_required``."""
    now = datetime.now(UTC)
    for key, principal in list(PRINCIPALS.items()):
        if principal.step_up_at is not None:
            PRINCIPALS[key] = dataclasses.replace(principal, step_up_at=now)


MEMBERS = {
    "soc-l2": ("rkeller",),
    "network-security": ("msteiner", "pfrei", "lmeier"),
    "finance": ("rhuber",),
}
USERS = ("rkeller", "rhuber", "pfrei", "msteiner", "lmeier", "aweber", "tadmin", "jmeier")


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_firewall_{secrets.token_hex(4)}"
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
    s.add_all(User(id=u, display_name=demo.USERS.get(u, (u.capitalize(),))[0]) for u in USERS)
    s.add_all(
        [
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(
                id="network-security",
                name="Network Security",
                capability=Capability.FIREWALL_POLICY,
            ),
            AssignmentGroup(id="finance", name="Finance", capability=Capability.TICKETING),
            SlaPolicy(
                id="request-high",
                name="Request high",
                priority=Priority.HIGH,
                targets={"resolution": {"minutes": 2880, "businessHours": True}},
            ),
        ]
    )
    await s.flush()
    s.add_all(GroupMember(group_id=g, user_id=u) for g, users in MEMBERS.items() for u in users)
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
                created_at=datetime(2026, 10, 27, 7, 31, tzinfo=UTC),
            ),
            Ticket(
                id=FW_REQ,
                type=TicketType.FIREWALL_REQUEST,
                title="Finance clients to Srv-Finance SMB",
                state="closed",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="network-security",
                requester_id="msteiner",
                created_by="msteiner",
                created_at=datetime(2022, 3, 14, 10, tzinfo=UTC),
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


async def set_next_ticket_number(session: AsyncSession, number: int) -> None:
    """The next ``nextval('ticket_number_seq')`` returns ``number`` (owner only)."""
    await session.execute(text("RESET ROLE"))
    await session.execute(text("SELECT setval('ticket_number_seq', :n)"), {"n": number - 1})
    await session.execute(text("SET LOCAL ROLE app_rw"))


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
def fortigate() -> FortiGateMock:
    """The firewall with SMB traffic of the last days on rule #88."""
    mock = FortiGateMock(now=lambda: NOW)
    file_server = (demo.FILE_SERVER, demo.FILE_SERVER_IP)
    mock.log_traffic(
        "fgt-t-1",
        NOW - timedelta(days=3),
        RULE_88,
        (demo.LAPTOP, demo.LAPTOP_IP),
        file_server,
        445,
        "SMB",
        48_213,
    )
    mock.log_traffic(
        "fgt-t-2",
        NOW - timedelta(days=2),
        RULE_88,
        ("ip:192.0.2.130", FINANCE_CLIENT_IP),
        file_server,
        445,
        "SMB",
        10_240,
    )
    mock.log_traffic(
        "fgt-t-3",
        NOW - timedelta(days=200),
        RULE_88,
        ("ip:192.0.2.77", "192.0.2.77"),
        file_server,
        445,
        "SMB",
        512,
    )
    return mock


@pytest.fixture
async def registry(fortigate: FortiGateMock) -> ConnectorRegistry:
    registry = ConnectorRegistry(now=lambda: NOW)
    await registry.register(fortigate)
    return registry


@pytest.fixture
def app(session: AsyncSession, caller: Caller, registry: ConnectorRegistry) -> FastAPI:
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

    gateway = FirewallGateway(registry)
    application.dependency_overrides[get_session] = per_request
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[get_firewall_gateway] = lambda: gateway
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


async def imported(client: httpx.AsyncClient, caller: Caller) -> dict[str, JsonValue]:
    caller.use("lmeier")
    response = await client.post("/firewall/rulebase/import")
    assert response.status_code == 200, response.text
    body: dict[str, JsonValue] = response.json()
    return body


def narrow_88(**overrides: JsonValue) -> dict[str, JsonValue]:
    body: dict[str, JsonValue] = {
        "sourceTicketId": INCIDENT,
        "ruleId": RULE_88,
        "kind": "narrow",
        "reasonMd": "Rule #88 let the infected laptop reach FS-ZH01. Finance clients only.",
        "sourceAddresses": [dict(FINANCE_CLIENTS)],
    }
    body.update(overrides)
    return body


def policies(mock: FortiGateMock) -> object:
    return copy.deepcopy((mock.policies, mock.addresses))


def strings(value: JsonValue) -> list[str]:
    assert isinstance(value, list)
    return [str(v) for v in value]
