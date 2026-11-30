"""A throwaway database per test session (same pattern as ``packages/db/tests/conftest.py``).

Each test gets one ``AsyncSession`` inside a transaction that is rolled back afterwards.
The app under test shares that session through a ``get_session`` override, so data a
fixture inserts is visible to the request and gone after the test.

The demo data is rule #88 and FW-REQ-31402; the demo seed itself arrives with VS-041.
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Protocol

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_contracts.enums import (
    ApprovalDecision,
    ApprovalSubjectType,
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
    Approval,
    AssignmentGroup,
    Edge,
    Entity,
    EntityAlias,
    Provenance,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url


class PrincipalFactory(Protocol):
    def __call__(
        self,
        *,
        max_classification: Classification = Classification.INTERNAL,
        grants: frozenset[str] = frozenset(),
        group_ids: frozenset[str] = frozenset(),
    ) -> Principal: ...


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _with_database(url: str, name: str) -> str:
    return make_url(url).set(database=name).render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(server, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    url = _with_database(server, name)
    try:
        upgrade(url)
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@pytest.fixture
async def session(database_url: str) -> AsyncIterator[AsyncSession]:
    """A session whose work is rolled back after the test."""
    engine = create_async_engine(sqlalchemy_url(database_url), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            db = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            try:
                yield db
            finally:
                await db.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


@pytest.fixture
def make_principal() -> PrincipalFactory:
    def factory(
        *,
        max_classification: Classification = Classification.INTERNAL,
        grants: frozenset[str] = frozenset(),
        group_ids: frozenset[str] = frozenset(),
    ) -> Principal:
        return Principal(
            user_id="rkeller",
            display_name="R. Keller",
            roles=frozenset({Role.ANALYST_L2}),
            group_ids=group_ids,
            max_classification=max_classification,
            grants=grants,
        )

    return factory


@pytest.fixture
def app(session: AsyncSession, make_principal: PrincipalFactory) -> FastAPI:
    application = create_app()

    async def shared_session() -> AsyncIterator[AsyncSession]:
        yield session

    application.dependency_overrides[get_session] = shared_session
    application.dependency_overrides[get_principal] = make_principal
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


class UsePrincipal(Protocol):
    def __call__(
        self,
        *,
        max_classification: Classification = Classification.INTERNAL,
        grants: frozenset[str] = frozenset(),
        group_ids: frozenset[str] = frozenset(),
    ) -> None: ...


@pytest.fixture
def use_principal(app: FastAPI, make_principal: PrincipalFactory) -> UsePrincipal:
    """``use_principal(max_classification=..., grants=..., group_ids=...)`` switches the caller."""

    def switch(
        *,
        max_classification: Classification = Classification.INTERNAL,
        grants: frozenset[str] = frozenset(),
        group_ids: frozenset[str] = frozenset(),
    ) -> None:
        principal = make_principal(
            max_classification=max_classification, grants=grants, group_ids=group_ids
        )
        app.dependency_overrides[get_principal] = lambda: principal

    return switch


RULE_88 = "firewall_rule:fw-zh-01-88"
FW_REQ = "FW-REQ-31402"
CID_INCIDENT = "SEC-INC-47702"
CONFIDENTIAL_SHARE = "share:srv-finance-payroll"
CID_MAIL = "mail:msg-47702-statement"


@pytest.fixture
async def demo(session: AsyncSession) -> None:
    """Rule #88, its zones, FW-REQ-31402 with two approvals, a CID incident and hidden entities."""
    session.add_all(
        [
            User(id="rhuber", display_name="R. Huber"),
            User(id="msteiner", display_name="M. Steiner"),
            User(id="pfrei", display_name="P. Frei"),
            User(id="rkeller", display_name="R. Keller"),
        ]
    )
    session.add_all(
        [
            AssignmentGroup(
                id="network-security",
                name="Network Security",
                capability=Capability.FIREWALL_POLICY,
            ),
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(id="ciso-office", name="CISO Office", capability=Capability.TICKETING),
        ]
    )
    await session.flush()
    session.add_all(
        [
            Ticket(
                id=FW_REQ,
                type=TicketType.FIREWALL_REQUEST,
                title="Finance clients to Srv-Finance SMB",
                state="closed",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="network-security",
                requester_id="rhuber",
                created_at=datetime(2022, 3, 14, 10, tzinfo=UTC),
            ),
            Ticket(
                id=CID_INCIDENT,
                type=TicketType.INCIDENT,
                title="Mail with client statement sent to wrong recipient",
                state="resolved",
                priority=Priority.MEDIUM,
                classification=Classification.CID,
                cid_fields=["descriptionMd"],
                assignment_group_id="soc-l2",
                created_at=datetime(2026, 9, 2, 13, 10, tzinfo=UTC),
            ),
            Ticket(
                id="SEC-INC-48213",
                type=TicketType.INCIDENT,
                title="Credential stealer on LAPTOP-ZH-0412",
                state="contained",
                priority=Priority.HIGH,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id="soc-l2",
                created_at=datetime(2026, 10, 20, 8, tzinfo=UTC),
            ),
        ]
    )
    entities = [
        (RULE_88, EntityKind.FIREWALL_RULE, "Rule #88 Office-Clients to Srv-Finance SMB", {}),
        ("zone:office-clients", EntityKind.ZONE, "Office-Clients", {}),
        ("zone:srv-finance", EntityKind.ZONE, "Srv-Finance", {}),
        ("device:laptop-zh-0412", EntityKind.DEVICE, "LAPTOP-ZH-0412", {}),
        ("user:jmeier", EntityKind.USER, "J. Meier", {}),
        (
            CONFIDENTIAL_SHARE,
            EntityKind.SHARE,
            "Srv-Finance payroll share",
            {"classification": "confidential"},
        ),
        (CID_MAIL, EntityKind.MAIL, "Client statement 47702", {"classification": "cid"}),
        ("group:finance-staff", EntityKind.GROUP, "Finance staff", {}),
    ]
    session.add_all(
        Entity(id=i, kind=k, display_name=n, attributes=a, sources=["fortigate"])
        for i, k, n, a in entities
    )
    await session.flush()
    session.add_all(
        [
            EntityAlias(alias="user:jmeier", entity_id="user:jmeier", source="active-directory"),
            EntityAlias(
                alias="user:jmeier@corp.example", entity_id="user:jmeier", source="entra-id"
            ),
            EntityAlias(alias=f"{RULE_88}", entity_id=RULE_88, source="fortigate"),
        ]
    )
    edges = [
        (RULE_88, "zone:office-clients", EdgeKind.ALLOWED_BY),
        (RULE_88, "zone:srv-finance", EdgeKind.ALLOWED_BY),
        ("device:laptop-zh-0412", "zone:office-clients", EdgeKind.LOCATED_IN),
        ("user:jmeier", "device:laptop-zh-0412", EdgeKind.LOGGED_ON_TO),
        ("user:jmeier", "group:finance-staff", EdgeKind.MEMBER_OF),
        ("group:finance-staff", CONFIDENTIAL_SHARE, EdgeKind.GRANTS_ACCESS_TO),
        ("user:jmeier", CID_MAIL, EdgeKind.RECEIVED),
        (CID_MAIL, "zone:srv-finance", EdgeKind.LOCATED_IN),
    ]
    session.add_all(Edge(from_id=f, to_id=t, kind=k, sources=["fortigate"]) for f, t, k in edges)
    session.add_all(
        [
            Approval(
                subject_type=ApprovalSubjectType.TICKET,
                subject_id=FW_REQ,
                step=2,
                requested_by="rhuber",
                approver_group_id="ciso-office",
                approver_id="pfrei",
                decision=ApprovalDecision.APPROVE,
                note="Second approval for SMB to a finance zone.",
                decided_at=datetime(2022, 3, 15, 14, tzinfo=UTC),
            ),
            Approval(
                subject_type=ApprovalSubjectType.TICKET,
                subject_id=FW_REQ,
                step=1,
                requested_by="rhuber",
                approver_group_id="network-security",
                approver_id="msteiner",
                decision=ApprovalDecision.APPROVE,
                note="Finance staff only, until FSSO is live.",
                decided_at=datetime(2022, 3, 15, 9, tzinfo=UTC),
            ),
            Approval(
                subject_type=ApprovalSubjectType.TICKET,
                subject_id=CID_INCIDENT,
                step=1,
                requested_by="rkeller",
                approver_group_id="soc-l2",
            ),
        ]
    )
    await session.flush()
    session.add(
        Provenance(
            object_id=RULE_88,
            request_ticket_id=FW_REQ,
            business_owner_id="rhuber",
            technical_owner_group_id="network-security",
            reason="Finance staff need SMB to Srv-Finance. Opened to all clients until FSSO.",
            next_review_at=datetime(2026, 12, 31, tzinfo=UTC),
        )
    )
    await session.flush()
