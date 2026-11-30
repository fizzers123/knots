"""A throwaway database per test session for Admin → Layers (LY-022).

Each test runs in one transaction that is rolled back afterwards; every request runs in a
savepoint of it as ``app_rw`` in the caller's scope. The people are the demo's roles:
``admin1`` and ``admin2`` (``platform_admin``), ``sbrunner`` (``approver`` in
``ciso-office``), ``hfrei`` (``approver`` elsewhere), ``slead`` (``soc_lead``), ``aweber``
(``auditor``) and ``rkeller`` (``analyst_l2``). The report key is a test key; the
backend ``fakelake`` is fictional.
"""

import itertools
import json
import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Final

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.layers.routes import get_bronze_settings
from vibesoar_api.layers.settings import get_report_key
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.layers import (
    ConformanceCase,
    ConformanceCaseResult,
    ConformanceEnvironment,
    ConformanceReportUpload,
)
from vibesoar_db import models as db
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_layers.conformance.report import configuration_sha256, signed_upload
from vibesoar_layers.settings import BronzeSettings

KEY = b"layers-api-test-key-0123456789abcdef"
"""A test key (no deployment's secret): at least 32 bytes, as ADR 0006 asks."""
BACKEND = "fakelake"
VERSION = "1.0.0"
CONFIGURATION = configuration_sha256({"instanceId": "lakehouse-test", "cap": "confidential"})
INSTANCE = "lakehouse-test"
OWNER_GROUP = "ciso-office"
JUSTIFICATION = "Lakehouse copy for hunting, outsourcing assessment OA-2026-17 in change mgmt"
NOW = datetime.now(UTC).replace(microsecond=0)


def make_principal(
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
    "admin1": make_principal("admin1", Role.PLATFORM_ADMIN),
    "admin2": make_principal("admin2", Role.PLATFORM_ADMIN),
    "sbrunner": make_principal("sbrunner", Role.APPROVER, groups=(OWNER_GROUP,)),
    "hfrei": make_principal("hfrei", Role.APPROVER, groups=("network-security",)),
    "adminowner": make_principal(
        "adminowner", Role.PLATFORM_ADMIN, Role.APPROVER, groups=(OWNER_GROUP,)
    ),
    "slead": make_principal("slead", Role.SOC_LEAD, groups=("soc-l2",)),
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "rkeller": make_principal("rkeller", Role.ANALYST_L2, groups=("soc-l2",)),
}


_RAN: Final = itertools.count()
"""Each report runs at its own second: two reports of one test never share a hash, which
the API refuses as ``already_uploaded``."""


def report(
    *,
    key: bytes = KEY,
    backend_id: str = BACKEND,
    adapter_version: str = VERSION,
    configuration: str = CONFIGURATION,
    environment: ConformanceEnvironment = ConformanceEnvironment.DEPLOYMENT,
    failed: tuple[ConformanceCase, ...] = (),
    ran_at: datetime | None = None,
) -> ConformanceReportUpload:
    return signed_upload(
        key,
        backend_id=backend_id,
        adapter_version=adapter_version,
        configuration_sha256=configuration,
        environment=environment,
        cases=[
            ConformanceCaseResult(case=c, passed=c not in failed, duration_ms=5)
            for c in ConformanceCase
        ],
        ran_at=ran_at if ran_at is not None else NOW - timedelta(minutes=1, seconds=next(_RAN)),
    )


def body(upload: ConformanceReportUpload) -> dict[str, object]:
    data: dict[str, object] = json.loads(upload.model_dump_json(by_alias=True))
    return data


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_layers_admin_{secrets.token_hex(4)}"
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
            s = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            try:
                s.add_all(db.User(id=u, display_name=u.capitalize()) for u in PRINCIPALS)
                await s.flush()
                await s.execute(text("SET LOCAL ROLE app_rw"))
                yield s
            finally:
                await s.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


@dataclass
class Caller:
    principal: Principal = field(default_factory=lambda: PRINCIPALS["admin1"])
    now: datetime = NOW
    key: bytes | None = KEY

    def use(self, name: str) -> None:
        """Act as ``name``, one second later: every step strictly after the last."""
        self.principal = PRINCIPALS[name]
        self.now = self.now + timedelta(seconds=1)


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

    async def key() -> bytes | None:
        return caller.key

    application.dependency_overrides[get_session] = per_request
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[get_report_key] = key
    application.dependency_overrides[get_bronze_settings] = lambda: BronzeSettings(
        retention_days=14
    )
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


async def system(session: AsyncSession) -> None:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))


async def unscoped(session: AsyncSession) -> None:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def outbox(session: AsyncSession) -> list[db.OutboxEvent]:
    """Every outbox event so far, read in system scope (then back to none)."""
    await system(session)
    try:
        rows = await session.scalars(
            select(db.OutboxEvent)
            .order_by(db.OutboxEvent.id)
            .execution_options(populate_existing=True)
        )
        return list(rows)
    finally:
        await unscoped(session)


async def activity_count(session: AsyncSession) -> int:
    await system(session)
    try:
        return int(await session.scalar(select(func.count()).select_from(db.ActivityEntry)) or 0)
    finally:
        await unscoped(session)


def new_id() -> str:
    return str(uuid.uuid4())
