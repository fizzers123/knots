"""AN-034: a throwaway database per test session; each test runs in one rolled back
transaction (as ``apps/api/tests/actions_api``).

The world is fictional: the incident ``SEC-INC-48213`` on ``LAPTOP-ZH-0412`` of J. Meier,
the C2 ``203.0.113.47`` as a CTI indicator of the instance ``cti-test``, documentation
addresses and ``.example`` domains only. The ``taxii-cti`` instance and ``cti.yaml`` are
patched into the service (no configuration loader in these tests).
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final
from uuid import UUID

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import Select, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.actions_api import get_registry
from vibesoar_api.cti import service
from vibesoar_api.identity.deps import get_deferrer
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connector_sdk.testing import FakeConnector
from vibesoar_contracts.base import JsonValue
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
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActivityEntry,
    AssignmentGroup,
    Edge,
    Entity,
    EntityAlias,
    GroupMember,
    OutboxEvent,
    Signal,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.config.connectors.compiled import CompiledConnectors, Endpoint, Instance

NOW: Final = datetime(2026, 10, 30, 9, 0, tzinfo=UTC)
INCIDENT: Final = "SEC-INC-48213"
HUNT: Final = "SEC-HUN-48230"
INSTANCE: Final = "cti-test"
PUBLISH: Final = "f2f265ab-38aa-5470-bad4-875f14209a37"
READ: Final = "ebc76be2-9180-5b2d-810d-269de39a3b17"
IDENTITY: Final = "identity--1b3d5f70-9a2c-5e4b-8d6f-0a1c3e5b7d90"
C2_INDICATOR: Final = "indicator--4c1f9a2e-7b3d-5e60-8a1c-2d4e6f8a0b13"
REVOKED_INDICATOR: Final = "indicator--5d2a0b3f-8c4e-5f71-9b2d-3e5f7a9b1c24"
STRICT_INDICATOR: Final = "indicator--6e3b1c40-9d5f-5082-8c3e-4f6a8b0c2d35"
OTHER_INDICATOR: Final = "indicator--7f4c2d51-0e60-5193-9d4f-5a7b9c1d3e46"
UNKNOWN_INDICATOR: Final = "indicator--8a5d3e62-1f71-52a4-8e50-6b8c0d2e4f57"
LAPTOP: Final = "device:laptop-zh-0412"
C2_IP: Final = "ip:203.0.113.47"
STRICT_DOMAIN: Final = "domain:update-check.example"
OTHER_DOMAIN: Final = "domain:invoices-portal.example"
REVOKED_IP: Final = "ip:203.0.113.99"
BANK_DOMAIN: Final = "example-privatbank.example"


def _principal(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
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
    "rkeller": _principal("rkeller", Role.ANALYST_L2, groups=("soc-l2",)),
    "avogel": _principal("avogel", Role.INCIDENT_RESPONDER, groups=("soc-l2",)),
    "pfrei": _principal("pfrei", Role.APPROVER, groups=("ciso-office",)),
    "bfrei": _principal("bfrei", Role.ANALYST_L2, groups=("network-security",)),
    "aweber": _principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "tadmin": _principal("tadmin", Role.PLATFORM_ADMIN),
}


def attributes(**overrides: str) -> dict[str, str]:
    """The ``taxii-cti`` instance's attributes (demo version 2's shape, fictional ids)."""
    found = {
        "instanceId": INSTANCE,
        "apiRoot": "/taxii/api1/",
        "readCollections": READ,
        "publishCollections": PUBLISH,
        "defaultClassification": "confidential",
        "identityId": IDENTITY,
        "identityName": "Example Privatbank AG",
        "identityCreated": "2026-10-28T06:00:00.000Z",
    }
    found.update(overrides)
    return found


def compiled(*, enabled: bool = True, **overrides: str) -> CompiledConnectors:
    """``taxii-cti`` and its writer ``taxii-cti-publish``; ``overrides`` go to whichever
    instance holds the attribute."""
    found = attributes(**overrides)
    writer_keys = {"identityId", "identityName", "identityCreated"}
    return CompiledConnectors(
        instances={
            "taxii-cti": Instance(
                connector_id="taxii-cti",
                endpoint=Endpoint(deployment="mock-world"),
                tenant="prod",
                secret_refs={"api-token": "taxii-cti/api-token"},
                attributes={k: v for k, v in found.items() if k not in writer_keys},
                enabled=True,
            ),
            "taxii-cti-publish": Instance(
                connector_id="taxii-cti-publish",
                endpoint=Endpoint(deployment="mock-world"),
                tenant="prod",
                secret_refs={"api-token": "taxii-cti-publish/api-token"},
                attributes={
                    "instanceId": found["instanceId"],
                    **{k: v for k, v in found.items() if k in writer_keys},
                },
                enabled=enabled,
            ),
        },
        providers={},
    )


@dataclass
class Config:
    """The ``connectors`` version the service sees; tests replace it."""

    connectors: CompiledConnectors | None = field(default_factory=compiled)


def _indicator(stix_id: str, *, state: str = "active", tlp: str | None = "amber") -> JsonValue:
    return {
        "stixId": stix_id,
        "version": "2026-10-28T06:00:00+00:00",
        "indicatorTypes": ["malicious-activity"],
        "confidence": 90,
        "validFrom": "2026-10-01T00:00:00+00:00",
        "validUntil": "2027-10-01T00:00:00+00:00",
        "tlp": tlp,
        "producer": "Example National CERT (fictional)",
        "collectionId": READ,
        "state": state,
        "active": state == "active",
    }


def _cti(*indicators: JsonValue) -> JsonValue:
    return {
        "source": "taxii-cti",
        "active": any(isinstance(i, dict) and i.get("active") is True for i in indicators),
        "indicators": list(indicators),
    }


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_cti_{secrets.token_hex(4)}"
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


def _entities() -> list[Entity]:
    return [
        Entity(
            id=LAPTOP,
            kind=EntityKind.DEVICE,
            display_name="LAPTOP-ZH-0412",
            attributes={
                "classification": "internal",
                "fqdn": f"laptop-zh-0412.corp.{BANK_DOMAIN}",
                "ipAddress": "192.0.2.45",
                "loggedOnUser": "jmeier",
            },
            sources=["defender-endpoint"],
        ),
        Entity(
            id="user:jmeier",
            kind=EntityKind.USER,
            display_name="Jana Meier",
            attributes={
                "sAMAccountName": "jmeier",
                "userPrincipalName": f"jmeier@{BANK_DOMAIN}",
                "mail": f"jana.meier@{BANK_DOMAIN}",
                "company": "Example Privatbank AG",
            },
            sources=["active-directory"],
        ),
        Entity(
            id="ip:192.0.2.45",
            kind=EntityKind.IP,
            display_name="192.0.2.45",
            attributes={},
            sources=["fortigate"],
        ),
        Entity(
            id="zone:office-clients",
            kind=EntityKind.ZONE,
            display_name="Office-Clients",
            attributes={"network": "192.0.2.0/24"},
            sources=["fortigate"],
        ),
        Entity(
            id="zone:internet",
            kind=EntityKind.ZONE,
            display_name="Internet",
            attributes={"network": "0.0.0.0/0"},
            sources=["fortigate"],
        ),
        Entity(
            id=C2_IP,
            kind=EntityKind.IP,
            display_name="203.0.113.47",
            attributes={f"cti.{INSTANCE}": _cti(_indicator(C2_INDICATOR))},
            sources=["taxii-cti"],
        ),
        Entity(
            id=REVOKED_IP,
            kind=EntityKind.IP,
            display_name="203.0.113.99",
            attributes={f"cti.{INSTANCE}": _cti(_indicator(REVOKED_INDICATOR, state="revoked"))},
            sources=["taxii-cti"],
        ),
        Entity(
            id=STRICT_DOMAIN,
            kind=EntityKind.DOMAIN,
            display_name="update-check.example",
            attributes={f"cti.{INSTANCE}": _cti(_indicator(STRICT_INDICATOR, tlp="amber_strict"))},
            sources=["taxii-cti"],
        ),
        Entity(
            id=OTHER_DOMAIN,
            kind=EntityKind.DOMAIN,
            display_name="invoices-portal.example",
            attributes={"cti.cti-other": _cti(_indicator(OTHER_INDICATOR))},
            sources=["taxii-cti"],
        ),
    ]


SIGNAL_TIMES: Final = (
    datetime(2026, 10, 27, 7, 36, 5, tzinfo=UTC),
    datetime(2026, 10, 27, 7, 37, 6, tzinfo=UTC),
)


async def _seed(s: AsyncSession) -> None:
    s.add_all(User(id=u, display_name=u.capitalize()) for u in PRINCIPALS)
    s.add_all(
        [
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(
                id="network-security", name="Network Security", capability=Capability.TICKETING
            ),
        ]
    )
    await s.flush()
    s.add_all(GroupMember(group_id="soc-l2", user_id=u) for u in ("rkeller", "avogel"))
    s.add(GroupMember(group_id="network-security", user_id="bfrei"))
    for ticket_id, kind, title, description in (
        (
            INCIDENT,
            TicketType.INCIDENT,
            "Malware contained on LAPTOP-ZH-0412",
            "C2 `203.0.113.47` and `update-check.example`; phishing from "
            "`invoices-portal.example`.",
        ),
        (HUNT, TicketType.THREAT_HUNT, "Hunt for the indicators", "`203.0.113.47`"),
    ):
        s.add(
            Ticket(
                id=ticket_id,
                type=kind,
                title=title,
                description_md=description,
                state="contained" if kind is TicketType.INCIDENT else "in_progress",
                priority=Priority.HIGH,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id="soc-l2",
                assignee_id="rkeller",
                created_at=datetime(2026, 10, 27, 7, 42, tzinfo=UTC),
            )
        )
    s.add_all(_entities())
    await s.flush()
    s.add(EntityAlias(alias=f"device:laptop-zh-0412.corp.{BANK_DOMAIN}", entity_id=LAPTOP))
    s.add(Edge(from_id="user:jmeier", to_id=LAPTOP, kind=EdgeKind.LOGGED_ON_TO))
    s.add(Edge(from_id=LAPTOP, to_id="ip:192.0.2.45", kind=EdgeKind.COMMUNICATES_WITH))
    s.add(
        ActivityEntry(
            ticket_id=INCIDENT,
            kind=ActivityKind.SYSTEM,
            text_md="created this ticket from an alert",
            entity_ref=LAPTOP,
        )
    )
    s.add(
        ActivityEntry(
            ticket_id=INCIDENT,
            kind=ActivityKind.SYSTEM,
            text_md="a revoked indicator was seen",
            entity_ref=REVOKED_IP,
        )
    )
    for n, observed in enumerate(SIGNAL_TIMES):
        s.add(
            Signal(
                source_id="defender-endpoint",
                external_id=f"an034-network-{n}",
                kind=SignalKind.EVENT,
                severity=SignalSeverity.HIGH,
                title="Connection to a CTI indicator",
                observed_at=observed,
                received_at=observed.replace(second=observed.second + 30),
                entity_refs=[LAPTOP, C2_IP],
                ticket_id=INCIDENT,
                disposition=SignalDisposition.CORRELATED,
                classification=Classification.CONFIDENTIAL,
            )
        )
    await s.flush()


@pytest.fixture
async def connection(database_url: str) -> AsyncIterator[AsyncConnection]:
    engine = create_async_engine(sqlalchemy_url(database_url), poolclass=NullPool)
    try:
        async with engine.connect() as conn:
            transaction = await conn.begin()
            try:
                yield conn
            finally:
                await transaction.rollback()
    finally:
        await engine.dispose()


@pytest.fixture
async def session(connection: AsyncConnection) -> AsyncIterator[AsyncSession]:
    db = AsyncSession(
        bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
    )
    try:
        await _seed(db)
        await db.execute(text("SET LOCAL ROLE app_rw"))
        yield db
    finally:
        await db.close()


@dataclass
class Caller:
    principal: Principal = field(default_factory=lambda: PRINCIPALS["rkeller"])

    def use(self, name: str) -> None:
        self.principal = PRINCIPALS[name]


@dataclass
class Deferred:
    run_ids: list[UUID] = field(default_factory=list)

    async def __call__(self, session: AsyncSession, run_id: UUID) -> None:
        self.run_ids.append(run_id)


@pytest.fixture
def caller() -> Caller:
    return Caller()


@pytest.fixture
def deferred() -> Deferred:
    return Deferred()


@pytest.fixture
def config(monkeypatch: pytest.MonkeyPatch) -> Config:
    """The connectors the test sets; no detection config, so AMBER is out."""
    found = Config()
    monkeypatch.setattr(service, "active_connectors", lambda: found.connectors)
    monkeypatch.setattr(service, "active_detection", lambda: None)
    return found


@pytest.fixture
async def registry() -> ConnectorRegistry:
    registry = ConnectorRegistry()
    await registry.register(FakeConnector())
    return registry


@pytest.fixture
def app(
    session: AsyncSession,
    caller: Caller,
    deferred: Deferred,
    registry: ConnectorRegistry,
    config: Config,
) -> FastAPI:
    del config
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
    application.dependency_overrides[get_now] = lambda: NOW
    application.dependency_overrides[get_deferrer] = lambda: deferred
    application.dependency_overrides[get_registry] = lambda: registry
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


async def _observe_outbox[T](session: AsyncSession, statement: Select[T]) -> list[T]:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        return list(await session.scalars(statement))
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def outbox_count(session: AsyncSession) -> int:
    [count] = await _observe_outbox(session, select(func.count()).select_from(OutboxEvent))
    return int(count)


async def outbox_since(session: AsyncSession, count: int) -> list[OutboxEvent]:
    return await _observe_outbox(
        session, select(OutboxEvent).order_by(OutboxEvent.id).offset(count)
    )
