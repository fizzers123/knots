"""A throwaway database per test session (pattern of ``packages/db/tests/conftest.py``).

Each test runs in one transaction that is rolled back afterwards. Demo rows are inserted
as the database owner, then the transaction switches to ``SET LOCAL ROLE app_rw``, so
requests, the revocation sweep and the writers run as a non-owner under row level
security. The PAM, PIM and EDR are the VS-017 mocks behind real SDK runners.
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
from pydantic import Field
from sqlalchemy import Select, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.access.pam import PamGateway
from vibesoar_api.access.runtime import AccessRuntime, LazyRegistry, attach_runtime, fixed
from vibesoar_api.access.settings import AccessSettings
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_connector_sdk import ActionParams, Connector
from vibesoar_connectors_mock import build_suite
from vibesoar_connectors_mock.base import ActionOutcome
from vibesoar_connectors_mock.entra_pim import (
    ActivateRoleParams,
    EntraPimMock,
)
from vibesoar_connectors_mock.suite import MockSuite
from vibesoar_contracts.enums import (
    Capability,
    Classification,
    EntityKind,
    Priority,
    RiskClass,
    Role,
)
from vibesoar_contracts.enums import TicketType as T
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    AccessSession,
    AssignmentGroup,
    Entity,
    EntityAlias,
    GroupMember,
    OutboxEvent,
    Ticket,
    User,
)
from vibesoar_db.rls import end_kept_scope
from vibesoar_db.settings import DbSettings, sqlalchemy_url

NOW = datetime.now(UTC).replace(microsecond=0)
"""Close to the database clock, so ``now()`` defaults and the request clock agree."""

INCIDENT = "SEC-INC-48213"
UNLINKED = "SEC-INC-48300"
MEDIUM = "SEC-INC-48301"
PROBLEM = "SEC-PRB-48302"
LAPTOP = "device:laptop-zh-0412"
LAPTOP_2 = "device:laptop-zh-0388"
FILE_SERVER = "device:fs-zh01"
HIDDEN = "device:hsm-zh-01"


def make_principal(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
    clearance: Classification = Classification.CONFIDENTIAL,
    step_up: bool = True,
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=clearance,
        step_up_at=datetime.now(UTC) if step_up else None,
    )


PRINCIPALS: dict[str, Principal] = {
    "avogel": make_principal("avogel", Role.INCIDENT_RESPONDER, groups=("soc-ir",)),
    "bfrei": make_principal("bfrei", Role.ANALYST_L2, groups=("soc-ir",)),
    "rkeller": make_principal("rkeller", Role.ANALYST_L1, groups=("soc-ir",)),
    "lmeier": make_principal("lmeier", Role.ANALYST_L2, groups=("network-security",)),
    "msteiner": make_principal("msteiner", Role.APPROVER, groups=("ciso-office",)),
    "pfrei": make_principal("pfrei", Role.APPROVER, groups=("ciso-office",)),
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN, clearance=Classification.CID),
}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_access_{secrets.token_hex(4)}"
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


def incident(
    ticket_id: str, *, priority: Priority = Priority.HIGH, state: str = "contained"
) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=T.INCIDENT,
        title="Credential stealer on LAPTOP-ZH-0412",
        state=state,
        priority=priority,
        classification=Classification.CONFIDENTIAL,
        assignment_group_id="soc-ir",
        assignee_id="avogel",
        created_at=NOW - timedelta(days=1),
    )


def history(ticket_id: str, priority: Priority = Priority.HIGH) -> list[OutboxEvent]:
    """Filed by KNOTS (detection), assigned to avogel by the L1 analyst."""
    return [
        OutboxEvent(
            event_type="ticket.created",
            aggregate_type="ticket",
            aggregate_id=ticket_id,
            actor_id=None,
            payload={"ticketId": ticket_id, "priority": priority.value, "assigneeId": None},
            occurred_at=NOW - timedelta(days=1),
        ),
        OutboxEvent(
            event_type="ticket.assigned",
            aggregate_type="ticket",
            aggregate_id=ticket_id,
            actor_id="rkeller",
            payload={"ticketId": ticket_id, "assigneeId": "avogel"},
            occurred_at=NOW - timedelta(hours=20),
        ),
    ]


def link(ticket_id: str, entity_ref: str, actor: str | None = None) -> OutboxEvent:
    """An event that names an entity on the ticket, e.g. a detection or enrichment."""
    return OutboxEvent(
        event_type="detection.entity_linked",
        aggregate_type="detection",
        aggregate_id=f"alert-{secrets.token_hex(3)}",
        actor_id=actor,
        payload={"ticketId": ticket_id, "entityRef": entity_ref},
        occurred_at=NOW - timedelta(hours=19),
    )


async def _seed(s: AsyncSession) -> None:
    s.add_all(User(id=u, display_name=u.capitalize()) for u in PRINCIPALS)
    s.add_all(
        [
            AssignmentGroup(id="soc-ir", name="Incident Response", capability=Capability.DETECTION),
            AssignmentGroup(
                id="network-security", name="Network", capability=Capability.FIREWALL_POLICY
            ),
            AssignmentGroup(id="ciso-office", name="CISO", capability=Capability.TICKETING),
            Entity(id=LAPTOP, kind=EntityKind.DEVICE, display_name="LAPTOP-ZH-0412"),
            Entity(id=LAPTOP_2, kind=EntityKind.DEVICE, display_name="LAPTOP-ZH-0388"),
            Entity(id=FILE_SERVER, kind=EntityKind.DEVICE, display_name="FS-ZH01"),
            Entity(
                id=HIDDEN,
                kind=EntityKind.DEVICE,
                display_name="HSM-ZH-01",
                attributes={"classification": "cid"},
            ),
            Entity(id="user:jmeier", kind=EntityKind.USER, display_name="Jana Meier"),
        ]
    )
    await s.flush()
    s.add(EntityAlias(alias="device:fs-zh01.corp.privatbank.example", entity_id=FILE_SERVER))
    s.add_all(
        GroupMember(group_id=g, user_id=u)
        for g, users in {
            "soc-ir": ("avogel", "bfrei", "rkeller"),
            "network-security": ("lmeier",),
            "ciso-office": ("msteiner", "pfrei"),
        }.items()
        for u in users
    )
    problem = Ticket(
        id=PROBLEM,
        type=T.PROBLEM,
        title="Recurring 7-Zip exposure",
        state="open",
        priority=Priority.HIGH,
        classification=Classification.INTERNAL,
        assignment_group_id="soc-ir",
        assignee_id="avogel",
        created_at=NOW - timedelta(days=1),
    )
    s.add_all(
        [
            incident(INCIDENT),
            incident(UNLINKED, state="in_progress"),
            incident(MEDIUM, priority=Priority.MEDIUM),
            problem,
        ]
    )
    await s.flush()
    for ticket_id, priority in (
        (INCIDENT, Priority.HIGH),
        (UNLINKED, Priority.HIGH),
        (MEDIUM, Priority.MEDIUM),
        (PROBLEM, Priority.HIGH),
    ):
        s.add_all(history(ticket_id, priority))
    s.add_all(
        [
            link(INCIDENT, "device:LAPTOP-ZH-0412"),
            link(INCIDENT, "device:fs-zh01.corp.privatbank.example"),
            link(INCIDENT, HIDDEN),
            link(MEDIUM, LAPTOP),
            link(PROBLEM, LAPTOP),
        ]
    )
    await s.flush()


@dataclass
class Db:
    connection: AsyncConnection
    session: AsyncSession

    def new_session(self) -> AsyncSession:
        return AsyncSession(
            bind=self.connection,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        )


@pytest.fixture
async def db(database_url: str) -> AsyncIterator[Db]:
    """The seed is released into the outer transaction: a request that fails rolls back its
    own work only (like the kernel's transaction per request)."""
    engine = create_async_engine(sqlalchemy_url(database_url), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            transaction = await connection.begin()
            session = AsyncSession(
                bind=connection, expire_on_commit=False, join_transaction_mode="create_savepoint"
            )
            try:
                await _seed(session)
                await session.execute(text("SET LOCAL ROLE app_rw"))
                await session.commit()
                yield Db(connection=connection, session=session)
            finally:
                await session.close()
                await transaction.rollback()
    finally:
        await engine.dispose()


@pytest.fixture
def session(db: Db) -> AsyncSession:
    return db.session


class ScopedActivateParams(ActivateRoleParams):
    """The production setup: a device scope is required, tenant-wide is impossible."""

    directory_scope_id: str = Field(pattern=r"^/devices/[A-Za-z0-9-]{1,64}$")


class TenantWideActivateParams(ActionParams):
    """A PIM without administrative-unit scopes (no ``directoryScopeId`` at all)."""

    user_id: str
    role: str
    ticket_id: str
    justification: str = Field(min_length=10, max_length=500)
    duration_minutes: int = Field(default=60, ge=15, le=480)

    def targets(self) -> list[str]:
        return [f"user:{self.user_id}"]


class TenantWidePim(EntraPimMock):
    """Entra PIM that can only activate tenant-wide."""

    def __init__(self) -> None:
        super().__init__()
        self._add_action(
            self._spec(
                "pim.activate_role",
                "Activate eligible role",
                RiskClass.HIGH,
                TenantWideActivateParams,
            ),
            TenantWideActivateParams,
            self._activate_tenant_wide,
        )

    def _activate_tenant_wide(
        self, params: TenantWideActivateParams, dry_run: bool
    ) -> ActionOutcome:
        return self._activate(ActivateRoleParams.model_validate(params.model_dump()), dry_run)


class ScopedPim(EntraPimMock):
    """Entra PIM with administrative-unit scopes, as JIT expects in production.

    The stock mock echoes ``directoryScopeId``; this one *requires* it.
    ``ignore_scope`` simulates a PIM that drops the scope; ``pending`` one that answers
    ``PendingProvisioning`` and provisions later.
    """

    def __init__(self) -> None:
        super().__init__()
        self.ignore_scope = False
        self.pending = False
        self._add_action(
            self._spec(
                "pim.activate_role", "Activate eligible role", RiskClass.HIGH, ScopedActivateParams
            ),
            ScopedActivateParams,
            self._activate_scoped,
        )

    def _activate_scoped(self, params: ScopedActivateParams, dry_run: bool) -> ActionOutcome:
        outcome = self._activate(params, dry_run)
        if not dry_run:
            assignment = self.active[(params.user_id, params.role)]
            if self.ignore_scope:
                assignment["directoryScopeId"] = "/"
            if self.pending:
                assignment["status"] = "PendingProvisioning"
        return outcome


@pytest.fixture
def suite() -> MockSuite:
    """The demo mocks, with an Entra PIM that supports device-scoped activation."""
    mocks = build_suite()
    mocks.entra_pim = ScopedPim()
    mocks.defender_endpoint.auto_isolate(LAPTOP, NOW - timedelta(hours=18), "Automated isolation")
    return mocks


def isolate(suite: MockSuite, device: str) -> None:
    """Defender isolated ``device`` (direct state change: one auto-isolate event per mock)."""
    suite.defender_endpoint.isolated[device] = "Full"


def connectors(suite: MockSuite) -> list[Connector]:
    return [suite.defender_endpoint, suite.entra_pim, suite.cyberark]


@pytest.fixture
def runtime(db: Db, suite: MockSuite) -> AccessRuntime:
    return AccessRuntime(
        settings=AccessSettings(revocation_loop=False, requests_per_minute=60),
        gateway=PamGateway(LazyRegistry([fixed(c) for c in connectors(suite)])),
        sessions=db.new_session,
        clock=lambda: NOW,
    )


@dataclass
class Caller:
    principal: Principal = field(default_factory=lambda: PRINCIPALS["avogel"])
    now: datetime = NOW

    def use(self, name: str, *, step_up: bool = True) -> None:
        base = PRINCIPALS[name]
        self.principal = Principal(
            user_id=base.user_id,
            display_name=base.display_name,
            roles=base.roles,
            group_ids=base.group_ids,
            max_classification=base.max_classification,
            step_up_at=datetime.now(UTC) if step_up else None,
        )


@pytest.fixture
def caller() -> Caller:
    return Caller()


@pytest.fixture
def app(session: AsyncSession, caller: Caller, runtime: AccessRuntime) -> FastAPI:
    application = create_app()
    attach_runtime(application, runtime)

    async def per_request() -> AsyncIterator[AsyncSession]:
        """Like ``kernel.db.get_session``: commit on success, roll back on error, and the
        scope the request kept ends with it, so the set-up after a request starts unscoped
        (FT-080). Commits only release savepoints; the test's outer transaction is rolled
        back at the end."""
        try:
            yield session
            await session.commit()
        except BaseException:
            await session.rollback()
            raise
        finally:
            end_kept_scope(session)

    application.dependency_overrides[get_session] = per_request
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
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


async def session_row(session: AsyncSession, session_id: str) -> AccessSession:
    row = await session.scalar(
        select(AccessSession)
        .where(AccessSession.id == session_id)
        .execution_options(populate_existing=True)
    )
    assert row is not None
    return row
