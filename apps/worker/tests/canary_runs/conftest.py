"""LV-013 test world: a throwaway database (smoke seed), PROD's signal sources in process,
the real intake and correlation, and a pump that plays the rest of PROD between canary
checks (enrichment writes the sections, automations evaluate with a fake engine).

Importing ``vibesoar_worker.canary`` imports ``vibesoar_worker.flows``, which registers
the flow normalisers for every source; the registry is reset right away (as in
``flow_runs``), so the intake here uses the built-in normalisers unless a test registers
its own. Everything runs as ``app_rw`` under row level security, like the worker.
"""

import os
import secrets
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import event, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

import vibesoar_worker.canary  # noqa: F401 - imports the flows package, reset below
from vibesoar_connector_sdk import ActionCatalog
from vibesoar_connector_sdk.catalog import ActionSpec
from vibesoar_connectors_mock.sources import SourceSuite, build_sources
from vibesoar_contracts.enums import Capability, ContextSectionKind, ContextStatus, RiskClass, Role
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.playbooks import PlaybookMode, PlaybookRun, PlaybookRunStatus, PlaybookStart
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import apply_system_scope
from vibesoar_db.seed import run_scenario
from vibesoar_db.settings import DbSettings
from vibesoar_worker.canary.injector import SourceInjector
from vibesoar_worker.canary.runner import CanaryRunner, CanarySettings
from vibesoar_worker.canary.service import CanaryService
from vibesoar_worker.detection.signals import SignalCorrelator
from vibesoar_worker.flows import automations
from vibesoar_worker.playbooks.loader import PlaybookLibrary
from vibesoar_worker.signals import normalisers
from vibesoar_worker.signals.intake import SignalIntake

normalisers.reset()

Sessions = async_sessionmaker[AsyncSession]
LIBRARY = PlaybookLibrary.builtin()


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    with throwaway_database("lv013") as url:
        yield url


@contextmanager
def throwaway_database(prefix: str) -> Iterator[str]:
    """A database of its own on the test server, migrated, smoke seed and the platform
    admins; dropped afterwards. For tests whose rows the shared one must not keep (a
    ``connector_activations`` row is append-only and pins its version)."""
    server = _server_url()
    name = f"vibesoar_test_{prefix}_{secrets.token_hex(4)}"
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
        engine = sync_engine(url)
        try:
            with Session(engine) as session, session.begin():
                run_scenario("smoke", session)
                for login, role in (
                    ("admin1", Role.PLATFORM_ADMIN),
                    ("admin2", Role.PLATFORM_ADMIN),
                    ("admin3", Role.PLATFORM_ADMIN),
                    ("lead1", Role.SOC_LEAD),
                ):
                    session.merge(db.User(id=login, display_name=login, roles=[role.value]))
        finally:
            engine.dispose()
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


RESET = (
    "TRUNCATE canary_runs, scenario_runs, shadow_runs, automation_runs, automation_rules, "
    "signal_flow_origins, flow_runs, flow_versions, flows, signals, signal_intake_counters, "
    "signal_source_cursors, outbox, ticket_tags, context_sections, ticket_sla_clocks, "
    "notifications",
    "DELETE FROM tickets",
    "DELETE FROM edges",
    "DELETE FROM entity_aliases",
    "DELETE FROM entities",
)
"""Everything a canary writes; the smoke users, groups and SLA policies stay. No
``CASCADE``: append-only tables (activity versions, audit) must not be truncated."""


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    engine = async_engine(database_url)
    makers = async_sessionmaker(engine, expire_on_commit=False)
    async with makers() as session, session.begin():
        for statement in RESET:
            await session.execute(text(statement))
    yield makers
    await engine.dispose()


def app_rw_sessions(database_url: str) -> Sessions:
    engine = async_engine(database_url)

    @event.listens_for(engine.sync_engine, "connect")
    def _as_app_rw(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    return async_sessionmaker(engine, expire_on_commit=False)


@pytest.fixture
async def sessions(database_url: str, owner: Sessions) -> AsyncIterator[Sessions]:
    makers = app_rw_sessions(database_url)
    yield makers
    await makers.kw["bind"].dispose()


@pytest.fixture(autouse=True)
def builtin_normalisers() -> Iterator[None]:
    normalisers.reset()
    yield
    normalisers.reset()


@dataclass
class FakeEngine:
    """Records every real start; a canary must never cause one."""

    started: list[tuple[str, PlaybookStart, str]] = field(default_factory=list)

    async def start(
        self, ticket_id: str, request: PlaybookStart, *, started_by: str
    ) -> PlaybookRun:
        self.started.append((ticket_id, request, started_by))
        return PlaybookRun(
            id=str(uuid.uuid5(uuid.NAMESPACE_URL, request.idempotency_key)),
            playbook_id=request.playbook_id,
            playbook_version=1,
            ticket_id=ticket_id,
            started_by=started_by,
            mode=PlaybookMode.BUILTIN,
            status=PlaybookRunStatus.RUNNING,
        )


def catalog() -> ActionCatalog:
    ids = (
        "mail.block_sender",
        "mail.purge",
        "entra.revoke_sessions",
        "edr.isolate_device",
        "edr.run_av_scan",
        "fw.block_ip",
    )
    return ActionCatalog(
        ActionSpec(
            id=i,
            connector_id="mock",
            capability=Capability.ORCHESTRATION,
            title=i,
            risk_class=RiskClass.LOW,
            supports_dry_run=True,
        )
        for i in ids
    )


async def enable_rules(owner: Sessions, *rule_ids: str) -> None:
    now = datetime.now(UTC)
    async with owner() as session, session.begin():
        await automations.install_builtin_rules(session, LIBRARY, catalog(), now)
        for rule_id in rule_ids:
            rule = await session.get(db.AutomationRule, rule_id)
            assert rule is not None
            at = now - timedelta(minutes=5)
            if rule.requires_approval:
                rule.enable_requested_by, rule.enable_requested_at = "admin1", at
            rule.enabled, rule.enabled_by, rule.enabled_at = True, "lead1", at


def _hex(n: int) -> str:
    return secrets.token_hex(n // 2)


async def add_flow_version(
    owner: Sessions,
    flow_id: str,
    version: int,
    *,
    status: FlowVersionStatus,
    source_id: str | None = None,
    stage: FlowStage = FlowStage.NORMALISE,
    promoted_minutes_ago: int = 60,
) -> None:
    """A version as sync, test, deploy and promote leave it (``retired`` = was in PROD)."""
    now = datetime.now(UTC)
    promoted_at = now - timedelta(minutes=promoted_minutes_ago)
    async with owner() as session, session.begin():
        if await session.get(db.Flow, flow_id) is None:
            session.add(
                db.Flow(
                    id=flow_id,
                    name=f"{flow_id} flow",
                    stage=stage,
                    source_id=source_id if source_id is not None else flow_id,
                    repository_path=f"flows/{flow_id}/",
                    enabled=False,
                )
            )
            await session.flush()
        session.add(
            db.FlowVersion(
                flow_id=flow_id,
                version=version,
                commit_sha=_hex(40),
                branch="main",
                notebook_sha256=_hex(64),
                test_sha256=_hex(64),
                author_id="admin1",
                committed_at=promoted_at - timedelta(hours=1),
                test_passed=True,
                tests_run=3,
                tests_failed=0,
                coverage_percent=Decimal(100),
                test_ran_at=promoted_at - timedelta(hours=1),
                environment=FlowEnvironment.TEST,
                deployed_by="admin1",
                deployed_at=promoted_at - timedelta(minutes=30),
                status=FlowVersionStatus.IN_TEST,
            )
        )
        await session.flush()
        session.add(
            db.FlowRun(
                flow_id=flow_id,
                version=version,
                environment=RunEnvironment.TEST,
                started_at=promoted_at - timedelta(minutes=20),
                ended_at=promoted_at - timedelta(minutes=20),
                status=FlowRunStatus.SUCCEEDED,
                input_count=1,
                output_count=1,
                rejected_count=0,
            )
        )
        await session.flush()
        await session.execute(
            update(db.FlowVersion)
            .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == version)
            .values(
                status=FlowVersionStatus.IN_PROD,
                environment=FlowEnvironment.PROD,
                promoted_by="admin2",
                promoted_at=promoted_at,
            )
        )
        if status is FlowVersionStatus.RETIRED:
            await session.execute(
                update(db.FlowVersion)
                .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == version)
                .values(status=FlowVersionStatus.RETIRED, environment=FlowEnvironment.NONE)
            )
        flow = await session.get(db.Flow, flow_id)
        assert flow is not None
        flow.enabled = True


async def version_row(owner: Sessions, flow_id: str, version: int) -> db.FlowVersion:
    async with owner() as session:
        row = await session.scalar(
            select(db.FlowVersion).where(
                db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == version
            )
        )
        assert row is not None
        return row


@dataclass
class Deferrals:
    """A watch's deferrals of record canaries (AN-104), recorded instead of queued."""

    run_ids: list[uuid.UUID] = field(default_factory=list)

    async def __call__(self, run_id: uuid.UUID) -> bool:
        self.run_ids.append(run_id)
        return True


@dataclass
class World:
    sessions: Sessions
    sources: SourceSuite
    intake: SignalIntake
    engine: FakeEngine
    runner: CanaryRunner
    service: CanaryService
    section_status: ContextStatus = ContextStatus.OK
    forgotten: int = 0
    before_pump: Callable[[], Awaitable[None]] | None = None
    """Runs first in every pump (a test's stand-in flow reads the PROD version here)."""

    async def enrich(self) -> None:
        """What the enrichment sweep does for new work items, in short: every section."""
        async with self.sessions() as session, session.begin():
            await apply_system_scope(session)
            ids = list(await session.scalars(select(db.Ticket.id)))
            for ticket_id in ids:
                await session.execute(
                    insert(db.ContextSection)
                    .values(
                        [
                            {
                                "ticket_id": ticket_id,
                                "kind": kind,
                                "status": self.section_status,
                                "source": "mock",
                                "fetched_at": datetime.now(UTC),
                            }
                            for kind in ContextSectionKind
                        ]
                    )
                    .on_conflict_do_nothing()
                )

    async def pump(self) -> None:
        if self.before_pump is not None:
            await self.before_pump()
        await self.intake.poll_once()
        await self.enrich()
        await automations.evaluate(self.sessions, self.engine, LIBRARY, datetime.now(UTC))

    def forget(self) -> None:
        self.forgotten += 1


@pytest.fixture
def world(sessions: Sessions) -> World:
    """The world on the legacy intake (``SignalIntake`` over the sources): the runner reads
    it as content does, whatever the default source is (notebooks since NB-060). The
    notebook path has its own tests (test_bronze_sealed, test_record_canaries,
    test_notebook_canary_live)."""
    sources = build_sources(generate=False, scheduled_outages=False)
    connectors = {s.connector_id: s for s in sources.all()}
    intake = SignalIntake(sessions, connectors, correlator=SignalCorrelator(sessions))
    runner = CanaryRunner(
        sessions,
        SourceInjector(connectors),
        settings=CanarySettings(timeout_seconds=4),
        connector_source="content",
    )
    holder: list[World] = []

    def forget() -> None:
        holder[0].forget()

    service = CanaryService(sessions, runner, forget_active_versions=forget)
    made = World(sessions, sources, intake, FakeEngine(), runner, service)
    holder.append(made)
    return made
