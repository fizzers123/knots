"""AN-024 test world: a throwaway database per test session, one rolled-back transaction per
test, requests under row level security as ``app_rw`` (the pattern of the KN-016 tests).

The ``legal_counsel`` role is not in the demo realm yet (AN-026): the people here are built
from the contract roles, and the tests decide under the demo's insider ``rbac`` version
(``config/rbac/next/``, :func:`under_demo`) or under baseline version 1.
Fictional: Legal's reference ``LH-2026-019``, the demo-like ids of ``SEC-INC-48198``.
"""

import hashlib
import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import Select, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.activity.consumer import process_pending
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_audit.writer import append_all
from vibesoar_contracts.activity import AttachmentKind, AttachmentMediaType, AttachmentScanStatus
from vibesoar_contracts.enums import (
    ActivityKind,
    Capability,
    Classification,
    ContextSectionKind,
    ContextStatus,
    Priority,
    Role,
    TicketType,
)
from vibesoar_contracts.signals import SignalDisposition, SignalKind, SignalSeverity
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActivityEntry,
    AssignmentGroup,
    AuditRecord,
    CommentAttachment,
    ContextSection,
    ExceptionDetailsRow,
    GroupMember,
    OutboxEvent,
    Signal,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_rbac

NOW = datetime(2026, 11, 17, 10, 0, tzinfo=UTC)
REPO = Path(__file__).resolve().parents[4]
DEMO = REPO / "config" / "rbac" / "next"

DLP = "SEC-INC-48198"
"""The DLP incident (confidential), with a child task and a linked signal."""
CHILD = "SEC-HUN-48199"
GRANDCHILD = "SEC-PRB-48197"
PARENT = "SEC-INC-48190"
"""The DLP incident's parent: a link."""
OTHER = "SEC-INC-48213"
"""Never held."""
EXCEPTION = "SEC-EXC-48600"
COVERED = "SEC-VUL-48700"
SIGNAL_ID = uuid.UUID("0b6f6c8e-5d0a-4a52-9a3e-2b5f3f2b9a24")
REASON = "Litigation expected over the client list copied to USB in October."
REFERENCE = "LH-2026-019"


def make_principal(
    user_id: str,
    *roles: Role,
    groups: tuple[str, ...] = (),
    clearance: Classification = Classification.INTERNAL,
) -> Principal:
    return Principal(
        user_id=user_id,
        display_name=user_id.capitalize(),
        roles=frozenset(roles),
        group_ids=frozenset(groups),
        max_classification=clearance,
    )


PRINCIPALS: dict[str, Principal] = {
    "ylang": make_principal("ylang", Role.LEGAL_COUNSEL, groups=("legal",)),
    "mkessler": make_principal("mkessler", Role.LEGAL_COUNSEL, groups=("legal",)),
    "tbrunner": make_principal("tbrunner", Role.LEGAL_COUNSEL, groups=("legal",)),
    "ckaiser": make_principal("ckaiser", Role.LEGAL_COUNSEL, groups=("legal",)),
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "rkeller": make_principal(
        "rkeller", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
    ),
    "rhuber": make_principal("rhuber", Role.APPROVER, groups=("soc-l2",)),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN),
}
"""Two counsels and a third, ylang, mkessler and tbrunner: the orderer, the requester of a
release, the decider."""
MEMBERS = {"legal": ("ylang", "mkessler", "tbrunner", "ckaiser"), "soc-l2": ("rkeller", "rhuber")}


@cache
def demo() -> CompiledRbac:
    return compile_rbac({p.stem: p.read_bytes() for p in sorted(DEMO.glob("*.yaml"))})


@contextmanager
def under_demo() -> Iterator[None]:
    compiled = demo()
    with use_policy(compiled.policy), use_attributes(compiled.attributes):
        yield


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_an024_{secrets.token_hex(4)}"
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


def _ticket(
    ticket_id: str,
    ticket_type: TicketType,
    state: str,
    *,
    parent: str | None = None,
    classification: Classification = Classification.CONFIDENTIAL,
) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=ticket_type,
        title="Fixture work item",
        state=state,
        priority=Priority.HIGH,
        classification=classification,
        assignment_group_id="soc-l2",
        parent_id=parent,
        created_at=datetime(2026, 10, 20, 8, tzinfo=UTC),
    )


async def _seed(s: AsyncSession) -> None:
    s.add_all(User(id=u, display_name=u.capitalize()) for u in PRINCIPALS)
    s.add_all(
        [
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(id="legal", name="Legal", capability=Capability.TICKETING),
        ]
    )
    await s.flush()
    s.add_all(GroupMember(group_id=g, user_id=u) for g, users in MEMBERS.items() for u in users)
    s.add(_ticket(PARENT, TicketType.INCIDENT, "in_progress"))
    await s.flush()
    s.add_all(
        [
            _ticket(DLP, TicketType.INCIDENT, "contained", parent=PARENT),
            _ticket(OTHER, TicketType.INCIDENT, "contained"),
            _ticket(EXCEPTION, TicketType.SECURITY_EXCEPTION, "active"),
            _ticket(COVERED, TicketType.VULNERABILITY, "open"),
        ]
    )
    await s.flush()
    s.add(_ticket(CHILD, TicketType.THREAT_HUNT, "in_progress", parent=DLP))
    await s.flush()
    s.add(_ticket(GRANDCHILD, TicketType.PROBLEM, "open", parent=CHILD))
    s.add(
        Signal(
            id=SIGNAL_ID,
            source_id="dlp-gateway",
            external_id="dlp-0001",
            kind=SignalKind.ALERT,
            severity=SignalSeverity.HIGH,
            title="USB copy of a client list",
            observed_at=datetime(2026, 10, 30, 7, tzinfo=UTC),
            received_at=datetime(2026, 10, 30, 7, 1, tzinfo=UTC),
            ticket_id=DLP,
            disposition=SignalDisposition.CORRELATED,
            classification=Classification.CONFIDENTIAL,
        )
    )
    s.add(
        ExceptionDetailsRow(
            ticket_id=EXCEPTION,
            risk_owner_id="rhuber",
            risk_statement="Legacy server cannot be patched before migration.",
            compensating_controls=[{"description": "Isolated network zone"}],
            requested_at=datetime(2026, 10, 1, tzinfo=UTC),
            approved_at=datetime(2026, 10, 1, tzinfo=UTC),
            expires_at=datetime(2026, 12, 20, tzinfo=UTC),
            reminder_at=datetime(2026, 11, 20, tzinfo=UTC),
            covered_ticket_ids=[COVERED],
        )
    )
    s.add(
        ContextSection(
            ticket_id=DLP,
            kind=ContextSectionKind.ENDPOINT,
            status=ContextStatus.OK,
            data={"device": "x"},
        )
    )
    await s.flush()
    entry = ActivityEntry(
        ticket_id=DLP,
        kind=ActivityKind.COMMENT,
        actor_id="rkeller",
        text_md="Screenshot of the USB event",
        classification=Classification.CONFIDENTIAL,
        created_at=datetime(2026, 10, 30, 8, tzinfo=UTC),
    )
    s.add(entry)
    await s.flush()
    png = bytes.fromhex("89504e470d0a1a0a")
    s.add(
        CommentAttachment(
            ticket_id=DLP,
            entry_id=entry.id,
            file_name="usb.png",
            media_type=AttachmentMediaType.PNG,
            kind=AttachmentKind.IMAGE,
            size_bytes=len(png),
            sha256=hashlib.sha256(png).hexdigest(),
            width=1,
            height=1,
            scan_status=AttachmentScanStatus.NOT_NEEDED,
            content=png,
            created_by="rkeller",
        )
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
    principal: Principal = field(default_factory=lambda: PRINCIPALS["ylang"])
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


async def system[T](session: AsyncSession, statement: Select[T]) -> list[T]:
    """Read like a system writer (RLS since 0010), then drop system scope again."""
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    await session.execute(text("SELECT set_config('vibesoar.max_classification', 'cid', true)"))
    try:
        return list(await session.scalars(statement))
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))
        await session.execute(
            text("SELECT set_config('vibesoar.max_classification', 'internal', true)")
        )


async def outbox_count(session: AsyncSession) -> int:
    [count] = await system(session, select(func.count()).select_from(OutboxEvent))
    return int(count)


async def outbox_since(session: AsyncSession, count: int) -> list[OutboxEvent]:
    return await system(session, select(OutboxEvent).order_by(OutboxEvent.id).offset(count))


async def assert_one_entry_and_record_each(
    session: AsyncSession, events: list[OutboxEvent]
) -> None:
    """Run the real activity consumer and audit writer; each event: one audit record, and
    one activity entry when it is about a ticket."""
    assert await process_pending(session, limit=1000) >= len(events)
    await session.run_sync(lambda s: append_all(s))
    for event in events:
        entries = await session.scalar(
            select(func.count())
            .select_from(ActivityEntry)
            .where(ActivityEntry.event_ref == str(event.event_id))
        )
        records = await session.scalar(
            select(func.count())
            .select_from(AuditRecord)
            .where(AuditRecord.details["eventId"].astext == str(event.event_id))
        )
        expected = 1 if event.aggregate_type == "ticket" else 0
        assert (event.event_type, entries, records) == (event.event_type, expected, 1)


async def assert_one_record_and_no_entry_each(
    session: AsyncSession, events: list[OutboxEvent]
) -> None:
    """Audited reads: one audit record each, never an activity entry."""
    await session.run_sync(lambda s: append_all(s))
    for event in events:
        entries = await session.scalar(
            select(func.count())
            .select_from(ActivityEntry)
            .where(ActivityEntry.event_ref == str(event.event_id))
        )
        records = await session.scalar(
            select(func.count())
            .select_from(AuditRecord)
            .where(AuditRecord.details["eventId"].astext == str(event.event_id))
        )
        assert (event.event_type, entries, records) == (event.event_type, 0, 1)
