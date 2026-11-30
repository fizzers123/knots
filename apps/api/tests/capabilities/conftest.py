"""A throwaway database per test session for Platform > Capabilities (NB-017).

Each test runs in one transaction that is rolled back afterwards; every request runs in a
savepoint of it as ``app_rw`` in the caller's scope. The ``world`` fixture adds what
exists before the cut-over: the shipped connector definitions as PROD version 1
(``ensure_baseline``), a few flows with versions, Bronze counters and decisions. No
notebook is in the database. People: ``admin1`` (``platform_admin``), ``slead``
(``soc_lead``), ``aweber`` (``auditor``), ``rkeller`` (``analyst_l2``), ``sbrunner``
(``approver``). All names, hosts and values are fictional.
"""

import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import text, update
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.connector_content.activation import ensure_baseline
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_contracts.decisions import DecisionStatus, FallbackReason
from vibesoar_contracts.enums import Capability, Classification, Role
from vibesoar_contracts.flows import (
    DecisionPoint,
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_db import models as db
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings, sqlalchemy_url

ROOT = Path(__file__).resolve().parents[4]
SHIPPED = ROOT / "connectors"
NOW = datetime.now(UTC).replace(microsecond=0)
WORLD_URL = "https://world.privatbank.example:8443"
"""The instance base URL the tests configure (``VIBESOAR_MOCK_WORLD_URL``), fictional."""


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
    "slead": make_principal("slead", Role.SOC_LEAD, groups=("soc-l1",)),
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "rkeller": make_principal("rkeller", Role.ANALYST_L2, groups=("soc-l1",)),
    "sbrunner": make_principal("sbrunner", Role.APPROVER, groups=("ciso-office",)),
}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_capabilities_{secrets.token_hex(4)}"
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


@pytest.fixture(autouse=True)
def world_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIBESOAR_MOCK_WORLD_URL", WORLD_URL)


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
                s.add_all(
                    [
                        db.AssignmentGroup(
                            id="soc-l1", name="SOC L1", capability=Capability.DETECTION
                        ),
                        db.AssignmentGroup(
                            id="soc-l2", name="SOC L2", capability=Capability.DETECTION
                        ),
                        db.AssignmentGroup(
                            id="insider-risk", name="Insider Risk", capability=Capability.UEBA
                        ),
                    ]
                )
                await s.flush()
                await s.execute(text("SET LOCAL ROLE app_rw"))
                yield s
            finally:
                await s.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


class AsOwner:
    """Seed rows as the table owner (no row security), then back to ``app_rw``."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def __aenter__(self) -> AsyncSession:
        await self.session.execute(text("RESET ROLE"))
        return self.session

    async def __aexit__(self, *_: object) -> None:
        await self.session.flush()
        await self.session.execute(text("SET LOCAL ROLE app_rw"))


async def system(session: AsyncSession) -> None:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))


async def unscoped(session: AsyncSession) -> None:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def add_flow(
    session: AsyncSession,
    flow_id: str,
    *,
    stage: FlowStage,
    source_id: str | None = None,
    point: DecisionPoint | None = None,
    prod: int | None = None,
    test: int | None = None,
) -> None:
    """A flow as today's sync leaves it, with a PROD and a TEST version if asked."""
    async with AsOwner(session) as s:
        s.add(
            db.Flow(
                id=flow_id,
                name=f"{flow_id} flow",
                stage=stage,
                source_id=source_id,
                decision_point=point,
                repository_path=f"flows/{flow_id}/",
                enabled=prod is not None,
            )
        )
        await s.flush()
        for number, promote in ((prod, True), (test, False)):
            if number is None:
                continue
            s.add(
                db.FlowVersion(
                    flow_id=flow_id,
                    version=number,
                    commit_sha=secrets.token_hex(20),
                    branch="main",
                    notebook_sha256=secrets.token_hex(32),
                    test_sha256=secrets.token_hex(32),
                    author_id="admin1",
                    committed_at=NOW - timedelta(days=2),
                    test_passed=True,
                    tests_run=3,
                    tests_failed=0,
                    coverage_percent=Decimal(100),
                    test_ran_at=NOW - timedelta(days=2),
                    environment=FlowEnvironment.TEST,
                    deployed_by="admin1",
                    deployed_at=NOW - timedelta(days=1),
                    status=FlowVersionStatus.IN_TEST,
                )
            )
            await s.flush()
            if promote:
                s.add(
                    db.FlowRun(
                        flow_id=flow_id,
                        version=number,
                        environment=RunEnvironment.TEST,
                        started_at=NOW - timedelta(hours=21),
                        ended_at=NOW - timedelta(hours=21),
                        status=FlowRunStatus.SUCCEEDED,
                        input_count=1,
                        output_count=1,
                        rejected_count=0,
                    )
                )
                await s.flush()
                await s.execute(
                    update(db.FlowVersion)
                    .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == number)
                    .values(
                        status=FlowVersionStatus.IN_PROD,
                        environment=FlowEnvironment.PROD,
                        promoted_by="sbrunner",
                        promoted_at=NOW - timedelta(hours=20),
                    )
                )


async def add_counters(session: AsyncSession, source_id: str, per_hour: int, hours: int) -> None:
    async with AsOwner(session) as s:
        start = NOW.replace(minute=0, second=0) - timedelta(hours=hours - 1)
        s.add_all(
            db.BronzeCounter(
                source_id=source_id,
                hour=start + timedelta(hours=n),
                stored=per_hour,
                bytes=per_hour * 1024,
                dropped_budget=0,
                shipped=0,
                gaps=0,
            )
            for n in range(hours)
        )


async def add_decisions(session: AsyncSession, point: DecisionPoint, count: int) -> None:
    async with AsOwner(session) as s:
        s.add_all(
            db.Decision(
                point=point,
                subject=f"signal:{uuid.uuid4()}",
                status=DecisionStatus.FALLBACK,
                requested_at=NOW - timedelta(hours=1),
                decided_at=NOW - timedelta(minutes=59),
                fallback_reason=FallbackReason.NO_FLOW,
                record={"verdict": "none"},
            )
            for _ in range(count)
        )


async def add_gold(
    session: AsyncSession, capability: Capability, dataset: str, observed_at: datetime
) -> None:
    """One Gold record (system scope, as the Gold runtime writes it). Its value is fictional
    and never read by the page."""
    await system(session)
    try:
        session.add(
            db.GoldRecord(
                capability=capability,
                dataset=dataset,
                record_key=f'["{uuid.uuid4()}"]',
                record={"marker": "MARKER-GOLD-VALUE"},
                record_sha256=secrets.token_hex(32),
                classification=Classification.INTERNAL,
                notebook_id=f"{capability.value}/gold",
                notebook_version=1,
                observed_at=observed_at,
            )
        )
        await session.flush()
    finally:
        await unscoped(session)


@pytest.fixture
async def world(session: AsyncSession) -> AsyncSession:
    """Today's rows before the cut-over: definitions, flows, counters, decisions."""
    await ensure_baseline(session, NOW - timedelta(days=30), SHIPPED)
    await add_flow(session, "sentinel", stage=FlowStage.NORMALISE, source_id="sentinel", prod=1)
    await add_flow(
        session, "defender-xdr", stage=FlowStage.NORMALISE, source_id="defender-xdr", prod=1, test=2
    )
    await add_flow(session, "portal", stage=FlowStage.NORMALISE, source_id="portal", prod=1)
    await add_flow(
        session,
        "simple-detection",
        stage=FlowStage.DETECT,
        point=DecisionPoint.DETECTION_RULES,
        prod=1,
    )
    await add_flow(
        session,
        "cmdb-service-context",
        stage=FlowStage.ENRICH,
        source_id="servicenow-cmdb",
        test=1,
    )
    await add_counters(session, "sentinel", 100, 30)
    await add_decisions(session, DecisionPoint.PHISHING_TRIAGE, 3)
    return session


@dataclass
class Caller:
    principal: Principal = field(default_factory=lambda: PRINCIPALS["admin1"])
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
