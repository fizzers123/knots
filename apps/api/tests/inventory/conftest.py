"""A throwaway database per test session (pattern of ``apps/api/tests/tickets``).

Each test runs in one transaction that is rolled back afterwards. The demo rows (a synced
inventory, the demo hosts, rule #88 and a few tickets) are inserted as the database owner,
then the transaction switches to ``SET LOCAL ROLE app_rw``, so every request runs as a
non-owner and row level security applies like in production.
"""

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
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.inventory import InventorySettings, get_inventory_settings
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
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
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActivityEntry,
    AssignmentGroup,
    Edge,
    Entity,
    EntityAlias,
    GroupMember,
    Service,
    ServiceInstance,
    Ticket,
    TicketService,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url

NOW = datetime(2026, 10, 30, 9, 0, tzinfo=UTC)
SYNCED = NOW - timedelta(minutes=10)

INCIDENT = "SEC-INC-48213"
CID_INCIDENT = "SEC-INC-47702"
PROBLEM = "SEC-PRB-48241"
VULNERABILITY = "SEC-VUL-45518"
LAPTOP = "device:laptop-zh-0412"
FILE_SERVER = "device:fs-zh01"
PROXY = "device:prx-zh-01"
CID_SERVER = "device:srv-cid-01"
RULE_88 = "firewall_rule:fw-zh-01-88"
SMB_SIGNING = "vulnerability:tenable-57608"


def make_principal(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
    clearance: Classification = Classification.INTERNAL,
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id,
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=clearance,
    )


PRINCIPALS: dict[str, Principal] = {
    "rkeller": make_principal(
        "rkeller", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
    ),
    "avogel": make_principal("avogel", Role.ANALYST_L1, groups=("soc-l1",)),
    "skaufmann": make_principal(
        "skaufmann", Role.INCIDENT_RESPONDER, groups=("soc-l2",), clearance=Classification.CID
    ),
    "auditor1": make_principal("auditor1", Role.AUDITOR, clearance=Classification.CONFIDENTIAL),
    "jmeier": make_principal("jmeier", Role.EMPLOYEE),
    "admin1": make_principal("admin1", Role.PLATFORM_ADMIN, clearance=Classification.CID),
}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_inventory_{secrets.token_hex(4)}"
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


def _device(entity_id: str, name: str, ip: str, instance: str | None, **extra: str) -> Entity:
    attributes: dict[str, object] = {"classification": "internal", "ipAddress": ip, **extra}
    if instance is not None:
        attributes["serviceInstanceId"] = instance
    return Entity(
        id=entity_id,
        kind=EntityKind.DEVICE,
        display_name=name,
        attributes=attributes,
        sources=["defender-endpoint", "servicenow-cmdb"],
    )


async def _seed(s: AsyncSession) -> None:
    s.add_all(
        [
            User(id="rkeller", display_name="R. Keller"),
            User(id="nammann", display_name="Nadia Ammann"),
            User(id="rhuber", display_name="R. Huber"),
            User(id="sbrunner", display_name="S. Brunner"),
            User(id="jmeier", display_name="Jana Meier"),
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(
                id="network-security",
                name="Network Security",
                capability=Capability.FIREWALL_POLICY,
            ),
        ]
    )
    await s.flush()
    s.add(GroupMember(group_id="soc-l2", user_id="rkeller"))
    s.add_all(
        [
            Service(
                id="AA-1042",
                name="Client Workplace",
                description="Managed Windows clients and virtual desktops of every site.",
                criticality="tier2",
                data_classification="confidential",
                owner_id="nammann",
                business_unit="IT Workplace Services",
                synced_at=SYNCED,
            ),
            Service(
                id="AA-1107",
                name="Finance File Services",
                criticality="tier1",
                data_classification="confidential",
                owner_id="rhuber",
                business_unit="Finance",
                synced_at=SYNCED,
            ),
            Service(
                id="AA-1301",
                name="Payments Hub",
                criticality="tier0",
                data_classification="cid",
                owner_id="sbrunner",
                business_unit="Payments Operations",
                synced_at=SYNCED,
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            ServiceInstance(
                id="AT-1043",
                service_id="AA-1042",
                environment="PROD",
                name="Client Workplace PROD",
                synced_at=SYNCED,
            ),
            ServiceInstance(
                id="AT-1044",
                service_id="AA-1042",
                environment="TEST",
                name="Client Workplace TEST",
                synced_at=SYNCED,
            ),
            ServiceInstance(
                id="AT-1108",
                service_id="AA-1107",
                environment="PROD",
                name="Finance File Services PROD",
                synced_at=SYNCED,
            ),
            ServiceInstance(
                id="AT-1302",
                service_id="AA-1301",
                environment="PROD",
                name="Payments Hub PROD",
                synced_at=SYNCED,
            ),
        ]
    )
    s.add_all(
        [
            _device(LAPTOP, "LAPTOP-ZH-0412", "192.0.2.45", "AT-1043"),
            _device(FILE_SERVER, "FS-ZH01", "198.51.100.20", "AT-1108"),
            _device(PROXY, "PRX-ZH-01", "198.51.100.10", None),
            _device(CID_SERVER, "SRV-CID-01", "198.51.100.99", "AT-1302", classification="cid"),
            Entity(
                id=RULE_88,
                kind=EntityKind.FIREWALL_RULE,
                display_name="Rule #88 Office-Clients to Srv-Finance SMB",
                attributes={
                    "classification": "internal",
                    "policy": {
                        "policyId": 88,
                        "sourceAddresses": [
                            {"name": "Office-Clients-Net", "network": "192.0.2.0/24"}
                        ],
                        "destinationAddresses": [
                            {"name": "FS-ZH01", "network": "198.51.100.20/32"}
                        ],
                    },
                },
                sources=["fortigate"],
            ),
            Entity(
                id=SMB_SIGNING,
                kind=EntityKind.VULNERABILITY,
                display_name="SMB signing not required",
                sources=["tenable"],
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            EntityAlias(
                alias="device:fs-zh01.corp.privatbank.example",
                entity_id=FILE_SERVER,
                source="servicenow-cmdb",
            ),
            EntityAlias(alias=FILE_SERVER, entity_id=FILE_SERVER, source="servicenow-cmdb"),
            Edge(
                from_id=FILE_SERVER, to_id=SMB_SIGNING, kind=EdgeKind.HAS_VULNERABILITY, sources=[]
            ),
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
                requester_id="jmeier",
                created_at=datetime(2026, 10, 27, 7, 42, tzinfo=UTC),
            ),
            Ticket(
                id=CID_INCIDENT,
                type=TicketType.INCIDENT,
                title="Client statement on SRV-CID-01 sent to the wrong recipient",
                state="in_progress",
                priority=Priority.MEDIUM,
                classification=Classification.CID,
                assignment_group_id="soc-l2",
                created_at=datetime(2026, 9, 2, 13, tzinfo=UTC),
            ),
            Ticket(
                id=PROBLEM,
                type=TicketType.PROBLEM,
                title="Rule #88 still open to all office clients",
                state="open",
                priority=Priority.HIGH,
                classification=Classification.INTERNAL,
                assignment_group_id="soc-l2",
                requester_id="jmeier",
                created_at=datetime(2026, 10, 28, 9, tzinfo=UTC),
            ),
            Ticket(
                id=VULNERABILITY,
                type=TicketType.VULNERABILITY,
                title="SMB signing not required",
                state="in_progress",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="soc-l2",
                created_at=datetime(2025, 11, 4, 8, tzinfo=UTC),
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            ActivityEntry(
                ticket_id=INCIDENT,
                kind=ActivityKind.SYSTEM,
                text_md="created this ticket from alert",
                entity_ref=LAPTOP,
                classification=Classification.CONFIDENTIAL,
            ),
            ActivityEntry(
                ticket_id=INCIDENT,
                kind=ActivityKind.COMMENT,
                text_md="Rule #88 is wider than FW-REQ-31402 asked for.",
                entity_ref=RULE_88,
                classification=Classification.CONFIDENTIAL,
            ),
            ActivityEntry(
                ticket_id=CID_INCIDENT,
                kind=ActivityKind.SYSTEM,
                text_md="created",
                entity_ref=CID_SERVER,
                classification=Classification.CID,
            ),
            ActivityEntry(
                ticket_id=PROBLEM, kind=ActivityKind.SYSTEM, text_md="created", entity_ref=RULE_88
            ),
            ActivityEntry(
                ticket_id=VULNERABILITY,
                kind=ActivityKind.SYSTEM,
                text_md="created",
                entity_ref=SMB_SIGNING,
            ),
            TicketService(ticket_id=PROBLEM, service_id="AA-1301"),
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
    """Who calls and when. Tests switch with ``caller.use("jmeier")``."""

    principal: Principal = field(default_factory=lambda: PRINCIPALS["rkeller"])
    now: datetime = NOW
    stale_after_seconds: int = 3600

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
    application.dependency_overrides[get_inventory_settings] = lambda: InventorySettings(
        inventory_stale_after_seconds=caller.stale_after_seconds
    )
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http
