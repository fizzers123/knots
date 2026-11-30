"""A throwaway database per test session for lakehouse hunts (LY-032), and the mock
world's Databricks workspace in process as the lakehouse.

Each test runs in one transaction that is rolled back afterwards. People, teams and work
items are written as the owner; every request then runs as ``app_rw`` in the caller's
scope, so the forced row level security of ``lakehouse_hunts`` applies as in production.

The lakehouse is ``databricks-lakehouse`` as it ships (``connectors/``), compiled and run
through ``DeclarativeConnector`` and the broker with OAuth M2M against
``vibesoar_mockworld.lakehouse_fixture``: real HTTP requests, no socket. Its templates
are the definition's own (version 1). Synthetic data only.
"""

import json
import os
import secrets
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.lakehouse_hunts import runtime
from vibesoar_api.lakehouse_hunts.runtime import HuntTemplate, templates_of
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now as tickets_now
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connector_sdk.broker import (
    ConnectorInstance,
    DeclarativeConnector,
    EgressPolicy,
    OAuthClient,
    RequestBroker,
)
from vibesoar_connector_sdk.content import read_directory
from vibesoar_connector_sdk.http import HttpPolicy, HttpTransport
from vibesoar_connectors_mock.remote.wire import HUNTER
from vibesoar_contracts.enums import Capability, Classification, Priority, Role, TicketType
from vibesoar_db import models as db
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_mockworld.lakehouse_fixture import LakehouseWorld, lakehouse_world

NOW: Final = datetime.now(UTC).replace(microsecond=0)
INCIDENT: Final = "SEC-INC-48213"
CID_INCIDENT: Final = "SEC-INC-47702"
HUNT: Final = "SEC-HUN-48230"
REQUEST: Final = "FW-REQ-31402"
CONNECTOR: Final = "databricks-lakehouse"
DEFINITION: Final = Path(__file__).resolve().parents[4] / "connectors" / CONNECTOR
C = Classification


def make_principal(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = ("soc-l2",),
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
    "rkeller": make_principal("rkeller", Role.ANALYST_L2),
    "skaufmann": make_principal("skaufmann", Role.INCIDENT_RESPONDER, clearance=C.CID),
    "avogel": make_principal("avogel", Role.ANALYST_L1),
    "slead": make_principal("slead", Role.SOC_LEAD, clearance=C.CID),
    "aweber": make_principal("aweber", Role.AUDITOR, groups=(), clearance=C.CID),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN, groups=(), clearance=C.CID),
    "sbrunner": make_principal("sbrunner", Role.APPROVER, groups=("ciso-office",)),
    "jmeier": make_principal("jmeier", Role.EMPLOYEE, groups=()),
    "lmeier": make_principal("lmeier", Role.ANALYST_L2, groups=("network-security",)),
}
"""``rkeller`` (L2, confidential) and ``skaufmann`` (responder, cid) may hunt; the others
may not, or cannot read the work items."""


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_hunts_{secrets.token_hex(4)}"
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


def _ticket(ticket_id: str, kind: TicketType, state: str, classification: C) -> db.Ticket:
    return db.Ticket(
        id=ticket_id,
        type=kind,
        title=f"Synthetic {kind.value}",
        state=state,
        priority=Priority.HIGH,
        classification=classification,
        assignment_group_id="soc-l2",
        created_at=NOW - timedelta(days=2),
    )


async def _reference(s: AsyncSession) -> None:
    s.add_all(db.User(id=u, display_name=u.capitalize()) for u in PRINCIPALS)
    s.add_all(
        [
            db.AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            db.AssignmentGroup(
                id="network-security", name="Network", capability=Capability.FIREWALL_POLICY
            ),
            db.AssignmentGroup(id="ciso-office", name="CISO", capability=Capability.TICKETING),
        ]
    )
    await s.flush()
    s.add_all(
        db.GroupMember(group_id="soc-l2", user_id=u)
        for u in ("rkeller", "skaufmann", "avogel", "slead")
    )
    s.add_all(
        [
            _ticket(INCIDENT, TicketType.INCIDENT, "contained", C.CONFIDENTIAL),
            _ticket(CID_INCIDENT, TicketType.INCIDENT, "in_progress", C.CID),
            _ticket(HUNT, TicketType.THREAT_HUNT, "in_progress", C.INTERNAL),
            _ticket(REQUEST, TicketType.FIREWALL_REQUEST, "open", C.INTERNAL),
        ]
    )
    await s.flush()


@pytest.fixture
async def session(database_url: str) -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(sqlalchemy_url(database_url), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            s = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            try:
                await _reference(s)
                await s.execute(text("SET LOCAL ROLE app_rw"))
                yield s
            finally:
                await s.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


@pytest.fixture
def world(tmp_path: Path) -> LakehouseWorld:
    return lakehouse_world(tmp_path, start=NOW)


def lakehouse_connector(world: LakehouseWorld) -> DeclarativeConnector:
    compiled = read_directory(DEFINITION).compile().compiled
    instance = ConnectorInstance(
        connector_id=CONNECTOR,
        base_url="http://mock-world",
        attributes={"tenant": world.tenant},
        secret_refs={"api-token": f"{CONNECTOR}/api-token"},
        oauth=OAuthClient(token_url=world.token_url, client_id=HUNTER.client_id, scope="all-apis"),
    )
    transport = HttpTransport(
        "http://mock-world",
        world.secrets,
        service="mock-world",
        policy=HttpPolicy(max_retries=0),
        transport=world.transport,
        egress=EgressPolicy(["mock-world"]),
    )
    broker = RequestBroker(
        instance,
        compiled,
        world.secrets,
        transport,
        proven=frozenset({"hunt", "peer_baseline"}),
        token_transport=world.transport,
    )
    return DeclarativeConnector(compiled, broker)


async def shipped_templates(_session: AsyncSession, connector_id: str) -> list[HuntTemplate]:
    if connector_id != CONNECTOR:
        return []
    return templates_of(read_directory(DEFINITION).compile().compiled, 1)


@pytest.fixture
async def lakehouse(world: LakehouseWorld) -> AsyncIterator[LakehouseWorld]:
    registry = ConnectorRegistry(redactor=world.secrets.redactor)
    await registry.register(lakehouse_connector(world))
    runtime.configure(registry)
    runtime.configure_templates(shipped_templates)
    try:
        yield world
    finally:
        runtime.configure(None)
        runtime.configure_templates(None)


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
def app(session: AsyncSession, caller: Caller, lakehouse: LakehouseWorld) -> FastAPI:
    del lakehouse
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
    application.dependency_overrides[tickets_now] = lambda: caller.now
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


async def outbox(session: AsyncSession, event_type: str) -> list[db.OutboxEvent]:
    """The outbox events of a type, read in system scope (then back to none)."""
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        rows = await session.scalars(
            select(db.OutboxEvent)
            .where(db.OutboxEvent.event_type == event_type)
            .execution_options(populate_existing=True)
        )
        return list(rows)
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


def dumps(value: object) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def window(days: int) -> dict[str, str]:
    return {
        "since": (NOW - timedelta(days=days)).isoformat().replace("+00:00", "Z"),
        "until": NOW.isoformat().replace("+00:00", "Z"),
    }
