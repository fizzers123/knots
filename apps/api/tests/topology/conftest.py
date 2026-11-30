"""GP-011 API test world: a throwaway database per session; each test runs in one
transaction that is rolled back. Fixture rows are written as the owner, requests run as
``app_rw`` under row level security, like in production. The connector registry holds
programmable fake connectors; the signal sources are configured per test."""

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
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.actions_api import runtime
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.signals import sources
from vibesoar_api.tickets.deps import get_now
from vibesoar_api.topology import probe, service
from vibesoar_connector_sdk import ConnectorRegistry
from vibesoar_connector_sdk.testing import FakeConnector
from vibesoar_contracts.enums import Classification, Role
from vibesoar_db import models as db
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings, sqlalchemy_url

NOW = datetime(2026, 10, 31, 9, 0, tzinfo=UTC)


def make_principal(user_id: str, *roles: Role) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset(roles),
        max_classification=Classification.CONFIDENTIAL,
    )


PRINCIPALS: dict[str, Principal] = {
    "admin2": make_principal("admin2", Role.PLATFORM_ADMIN),
    "pfrei": make_principal("pfrei", Role.SOC_LEAD),
    "aweber": make_principal("aweber", Role.AUDITOR),
    "lmeier": make_principal("lmeier", Role.ANALYST_L1),
    "rkeller": make_principal("rkeller", Role.ANALYST_L2),
    "responder": make_principal("responder", Role.INCIDENT_RESPONDER),
    "approver": make_principal("approver", Role.APPROVER),
    "employee": make_principal("employee", Role.EMPLOYEE),
    "nobody": make_principal("nobody"),
}
READERS = ("admin2", "pfrei", "aweber")
DENIED = ("lmeier", "rkeller", "responder", "approver", "employee", "nobody")


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_gp011_{secrets.token_hex(4)}"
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


@pytest.fixture
async def session(database_url: str) -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(sqlalchemy_url(database_url), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            db_session = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            try:
                db_session.add_all(
                    db.User(
                        id=p.user_id, display_name=p.display_name, roles=[r.value for r in p.roles]
                    )
                    for p in PRINCIPALS.values()
                )
                await db_session.flush()
                await db_session.execute(text("SET LOCAL ROLE app_rw"))
                yield db_session
            finally:
                await db_session.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


@dataclass
class Caller:
    principal: Principal = field(default_factory=lambda: PRINCIPALS["admin2"])
    now: datetime = NOW

    def use(self, name: str) -> None:
        self.principal = PRINCIPALS[name]


@pytest.fixture
def caller() -> Caller:
    return Caller()


@pytest.fixture
def edr() -> FakeConnector:
    return FakeConnector(connector_id="fake-edr", area="fake", product="Fake EDR")


@pytest.fixture
def directory() -> FakeConnector:
    return FakeConnector(connector_id="fake-dir", area="dir", product="Fake Directory")


@pytest.fixture
async def registry(
    edr: FakeConnector, directory: FakeConnector
) -> AsyncIterator[ConnectorRegistry]:
    connectors = ConnectorRegistry()
    await connectors.register(edr)
    await connectors.register(directory)
    runtime.configure(connectors)
    try:
        yield connectors
    finally:
        probe.forget(connectors)
        runtime.configure(None)


@pytest.fixture(autouse=True)
def signal_sources() -> Iterator[None]:
    """Two sources: a SIEM only the intake reads, and the fake EDR's alert feed; plus the
    staff portal, which is KNOTS itself and no node of the star."""
    sources.configure(
        (
            sources.SourceInfo("fake-siem", "Fake SIEM", continuous=False),
            sources.SourceInfo("fake-edr", "Fake EDR", continuous=False),
            sources.SourceInfo("portal", "KNOTS staff portal", continuous=False),
        )
    )
    try:
        yield
    finally:
        sources.configure(None)


@pytest.fixture(autouse=True)
def demo_mode(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("VIBESOAR_DEMO_CONNECTORS", "http")
    service.connector_mode.cache_clear()
    try:
        yield
    finally:
        service.connector_mode.cache_clear()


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

    application.dependency_overrides[get_session] = per_request
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


class AsOwner:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def __aenter__(self) -> AsyncSession:
        await self.session.execute(text("RESET ROLE"))
        return self.session

    async def __aexit__(self, *_: object) -> None:
        await self.session.flush()
        await self.session.execute(text("SET LOCAL ROLE app_rw"))
