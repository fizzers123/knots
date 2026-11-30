"""LV-013 API test world: a throwaway database per session; each test runs in one
transaction that is rolled back. Fixture rows are written as the owner, requests run as
``app_rw`` under row level security, like in production."""

import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import func, select, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_audit.writer import append_all
from vibesoar_contracts.content_tests import (
    CanaryRunStatus,
    CanaryStepName,
    CanaryStepStatus,
    CanaryTrigger,
)
from vibesoar_contracts.enums import Classification, Role
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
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
    "admin1": make_principal("admin1", Role.PLATFORM_ADMIN),
    "admin2": make_principal("admin2", Role.PLATFORM_ADMIN),
    "admin3": make_principal("admin3", Role.PLATFORM_ADMIN),
    "pfrei": make_principal("pfrei", Role.SOC_LEAD),
    "aweber": make_principal("aweber", Role.AUDITOR),
    "lmeier": make_principal("lmeier", Role.ANALYST_L1),
}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_lv013a_{secrets.token_hex(4)}"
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
    principal: Principal = field(default_factory=lambda: PRINCIPALS["admin3"])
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


class AsOwner:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def __aenter__(self) -> AsyncSession:
        await self.session.execute(text("RESET ROLE"))
        return self.session

    async def __aexit__(self, *_: object) -> None:
        await self.session.flush()
        await self.session.execute(text("SET LOCAL ROLE app_rw"))


async def add_version(
    session: AsyncSession,
    flow_id: str,
    version: int,
    *,
    status: FlowVersionStatus,
    promoted_at: datetime,
    degraded_run: uuid.UUID | None = None,
) -> None:
    """A version as sync, test, deploy and promote leave it."""
    async with AsOwner(session) as s:
        if await s.get(db.Flow, flow_id) is None:
            s.add(
                db.Flow(
                    id=flow_id,
                    name=f"{flow_id} flow",
                    stage=FlowStage.NORMALISE,
                    source_id=flow_id,
                    repository_path=f"flows/{flow_id}/",
                    enabled=False,
                )
            )
            await s.flush()
        s.add(
            db.FlowVersion(
                flow_id=flow_id,
                version=version,
                commit_sha=secrets.token_hex(20),
                branch="main",
                notebook_sha256=secrets.token_hex(32),
                test_sha256=secrets.token_hex(32),
                author_id="admin1",
                committed_at=promoted_at - timedelta(hours=2),
                test_passed=True,
                tests_run=3,
                tests_failed=0,
                coverage_percent=Decimal(100),
                test_ran_at=promoted_at - timedelta(hours=2),
                environment=FlowEnvironment.TEST,
                deployed_by="admin1",
                deployed_at=promoted_at - timedelta(hours=1),
                status=FlowVersionStatus.IN_TEST,
            )
        )
        await s.flush()
        s.add(
            db.FlowRun(
                flow_id=flow_id,
                version=version,
                environment=RunEnvironment.TEST,
                started_at=promoted_at - timedelta(minutes=50),
                ended_at=promoted_at - timedelta(minutes=50),
                status=FlowRunStatus.SUCCEEDED,
                input_count=1,
                output_count=1,
                rejected_count=0,
            )
        )
        await s.flush()
        where = (db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == version)
        await s.execute(
            update(db.FlowVersion)
            .where(*where)
            .values(
                status=FlowVersionStatus.IN_PROD,
                environment=FlowEnvironment.PROD,
                promoted_by="admin2",
                promoted_at=promoted_at,
            )
        )
        if status is FlowVersionStatus.RETIRED:
            await s.execute(
                update(db.FlowVersion)
                .where(*where)
                .values(status=FlowVersionStatus.RETIRED, environment=FlowEnvironment.NONE)
            )
        if status is FlowVersionStatus.DEGRADED:
            assert degraded_run is not None
            await s.execute(
                update(db.FlowVersion)
                .where(*where)
                .values(
                    status=FlowVersionStatus.DEGRADED,
                    degraded_at=promoted_at + timedelta(minutes=1),
                    degraded_canary_run_id=degraded_run,
                )
            )
        flow = await s.get(db.Flow, flow_id)
        assert flow is not None
        flow.enabled = True


def steps(failed: CanaryStepName | None = None) -> list[dict[str, object]]:
    found: list[dict[str, object]] = []
    reached = True
    for name in CanaryStepName:
        if not reached:
            status = CanaryStepStatus.SKIPPED
        elif name is failed:
            status, reached = CanaryStepStatus.FAILED, False
        else:
            status = CanaryStepStatus.PASSED
        found.append({"name": name.value, "status": status.value, "durationMs": 5})
    return found


async def add_run(
    session: AsyncSession,
    *,
    flow_id: str | None = None,
    version: int | None = None,
    automation_id: str | None = None,
    status: CanaryRunStatus = CanaryRunStatus.PASSED,
    minutes_ago: int = 1,
    failed: CanaryStepName | None = None,
    trigger: CanaryTrigger = CanaryTrigger.SCHEDULE,
    ticket_id: str | None = None,
) -> uuid.UUID:
    run_id = uuid.uuid4()
    started = NOW - timedelta(minutes=minutes_ago)
    error = status is CanaryRunStatus.ERROR
    session.add(
        db.CanaryRun(
            id=run_id,
            flow_id=flow_id,
            version=version,
            automation_id=automation_id,
            trigger=trigger,
            status=status,
            started_at=started,
            ended_at=None if status is CanaryRunStatus.RUNNING else started + timedelta(seconds=20),
            steps=[
                {**s, "status": "skipped"} if error else s
                for s in steps(failed if status is CanaryRunStatus.FAILED else None)
            ],
            error_summary="injection failed: ConnectorUnavailableError" if error else None,
            ticket_id=ticket_id,
        )
    )
    await session.flush()
    return run_id


async def audit_and_activity(session: AsyncSession, event_type: str) -> tuple[int, int]:
    """Run the real consumers: audit records and activity entries of ``event_type``."""
    await process_pending(session, limit=1000)
    await session.run_sync(lambda s: append_all(s))
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        ids = [
            str(e)
            for e in await session.scalars(
                select(db.OutboxEvent.event_id).where(db.OutboxEvent.event_type == event_type)
            )
        ]
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
    entries = await session.scalar(
        select(func.count())
        .select_from(db.ActivityEntry)
        .where(db.ActivityEntry.event_ref.in_(ids))
    )
    records = await session.scalar(
        select(func.count())
        .select_from(db.AuditRecord)
        .where(db.AuditRecord.details["eventId"].astext.in_(ids))
    )
    return int(records or 0), int(entries or 0)
