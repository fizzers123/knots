"""The exception sweep: one reminder 30 days before expiry, automatic expiry, and an expired
exception reopens the work items it covered. Each change: one activity entry, one audit
record.

A throwaway database per test session; each test runs in one transaction that is rolled
back. Rows are inserted as the owner, then the transaction switches to ``app_rw`` like the
worker in production; the sweep scopes itself to the system writer. (No ``conftest.py``:
``apps/api/tests/exceptions`` already uses that package name.)
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.activity.consumer import process_pending
from vibesoar_audit.writer import append_all
from vibesoar_contracts.enums import Capability, Classification, Priority, TicketType
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActivityEntry,
    AssignmentGroup,
    AuditRecord,
    ExceptionDetailsRow,
    Notification,
    OutboxEvent,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_worker.app import app
from vibesoar_worker.exceptions import TASK_NAME, sweep
from vibesoar_worker.exceptions.sweep import REMINDER

EXC_ACTIVE = "SEC-EXC-48600"
EXC_APPROVED = "SEC-EXC-48601"
VULN = "SEC-VUL-48700"
VULN_CLOSED = "SEC-VUL-48701"
FINDING = "SEC-FND-48500"
EXPIRES = datetime(2026, 11, 20, tzinfo=UTC)
REQUESTED = datetime(2026, 4, 1, 8, tzinfo=UTC)


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_exceptions_{secrets.token_hex(4)}"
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


def _ticket(ticket_id: str, ticket_type: TicketType, state: str, group: str) -> Ticket:
    return Ticket(
        id=ticket_id,
        type=ticket_type,
        title="Fixture work item",
        state=state,
        priority=Priority.MEDIUM,
        classification=Classification.CONFIDENTIAL,
        assignment_group_id=group,
        created_at=REQUESTED,
    )


def _details(ticket_id: str, expires: datetime, covered: list[str]) -> ExceptionDetailsRow:
    return ExceptionDetailsRow(
        ticket_id=ticket_id,
        risk_owner_id="pfrei",
        risk_statement="Legacy server cannot be patched before the migration.",
        compensating_controls=[{"description": "Isolated network zone"}],
        requested_at=REQUESTED,
        approved_at=REQUESTED,
        expires_at=expires,
        reminder_at=expires - timedelta(days=30),
        covered_ticket_ids=covered,
    )


async def _seed(s: AsyncSession) -> None:
    s.add_all([User(id="pfrei", display_name="Petra Frei"), User(id="agrc", display_name="A Grc")])
    s.add_all(
        [
            AssignmentGroup(id="grc", name="GRC", capability=Capability.TICKETING),
            AssignmentGroup(
                id="vuln-mgmt", name="Vulnerability Mgmt", capability=Capability.DETECTION
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            _ticket(EXC_ACTIVE, TicketType.SECURITY_EXCEPTION, "active", "grc"),
            _ticket(EXC_APPROVED, TicketType.SECURITY_EXCEPTION, "approved", "grc"),
            _ticket(VULN, TicketType.VULNERABILITY, "resolved", "vuln-mgmt"),
            _ticket(VULN_CLOSED, TicketType.VULNERABILITY, "closed", "vuln-mgmt"),
            _ticket(FINDING, TicketType.FINDING, "risk_accepted", "grc"),
        ]
    )
    await s.flush()
    s.add_all(
        [
            _details(EXC_ACTIVE, EXPIRES, [VULN, FINDING, VULN_CLOSED]),
            _details(EXC_APPROVED, EXPIRES + timedelta(days=3), []),
        ]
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


REMINDER_DUE = EXPIRES - timedelta(days=25)
AFTER_EXPIRY = EXPIRES + timedelta(hours=1)


async def _events(session: AsyncSession) -> list[OutboxEvent]:
    return list(await session.scalars(select(OutboxEvent).order_by(OutboxEvent.id)))


async def _state(session: AsyncSession, ticket_id: str) -> str:
    row = await session.scalar(
        select(Ticket).where(Ticket.id == ticket_id).execution_options(populate_existing=True)
    )
    assert row is not None
    return row.state


async def _assert_one_entry_and_record_each(
    session: AsyncSession, events: list[OutboxEvent]
) -> None:
    assert await process_pending(session, limit=1000) == len(events)
    assert await session.run_sync(lambda s: append_all(s)) == len(events)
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
        assert (event.event_type, entries, records) == (event.event_type, 1, 1)


async def test_nothing_happens_before_the_reminder(session: AsyncSession) -> None:
    report = await sweep(session, EXPIRES - timedelta(days=31))
    assert (report.reminded, report.expired) == ([], [])
    assert await _events(session) == []


async def test_reminder_once_per_expiry(session: AsyncSession) -> None:
    report = await sweep(session, REMINDER_DUE)
    assert sorted(report.reminded) == [EXC_ACTIVE, EXC_APPROVED]
    assert report.expired == []
    events = await _events(session)
    assert [e.event_type for e in events] == [REMINDER, REMINDER]
    assert events[0].actor_id is None
    notified = list(await session.scalars(select(Notification.user_id)))
    assert notified == ["pfrei", "pfrei"]

    again = await sweep(session, REMINDER_DUE + timedelta(hours=1))
    assert again.reminded == []
    await _assert_one_entry_and_record_each(session, events)
    notes = list(await session.scalars(select(ActivityEntry.text_md)))
    assert any("expires on 2026-11-20" in n for n in notes)


async def test_expiry_reopens_the_covered_work_items(session: AsyncSession) -> None:
    """A closed work item stays closed: there is no transition out of ``closed``."""
    await sweep(session, REMINDER_DUE)
    reminders = len(await _events(session))
    report = await sweep(session, AFTER_EXPIRY)
    assert report.expired == [EXC_ACTIVE]
    assert sorted(report.reopened) == [FINDING, VULN]
    assert await _state(session, EXC_ACTIVE) == "expired"
    assert await _state(session, VULN) == "in_progress"
    assert await _state(session, FINDING) == "remediation"
    assert await _state(session, VULN_CLOSED) == "closed"
    assert await _state(session, EXC_APPROVED) == "approved"

    events = (await _events(session))[reminders:]
    assert [(e.event_type, e.aggregate_id) for e in events] == [
        ("ticket.transitioned", VULN),
        ("ticket.transitioned", FINDING),
        ("ticket.transitioned", EXC_ACTIVE),
    ]
    assert events[0].payload["exceptionId"] == EXC_ACTIVE
    assert events[2].payload["unchangedTicketIds"] == [VULN_CLOSED]
    expired = await session.scalar(select(Ticket.closed_at).where(Ticket.id == EXC_ACTIVE))
    assert expired is not None
    reopened = await session.scalar(select(Ticket.closed_at).where(Ticket.id == VULN))
    assert reopened is None

    again = await sweep(session, AFTER_EXPIRY + timedelta(minutes=5))
    assert (again.expired, again.reopened) == ([], [])
    await _assert_one_entry_and_record_each(session, await _events(session))


async def test_an_approved_but_never_activated_exception_expires(session: AsyncSession) -> None:
    await sweep(session, AFTER_EXPIRY)
    before = len(await _events(session))
    report = await sweep(session, EXPIRES + timedelta(days=3, hours=1))
    assert report.expired == [EXC_APPROVED]
    assert await _state(session, EXC_APPROVED) == "expired"
    [event] = (await _events(session))[before:]
    assert (event.event_type, event.aggregate_id) == ("ticket.transitioned", EXC_APPROVED)
    assert (event.payload["fromState"], event.payload["toState"]) == ("approved", "expired")
    await _assert_one_entry_and_record_each(session, await _events(session))


async def test_a_moved_expiry_gets_a_new_reminder(session: AsyncSession) -> None:
    await sweep(session, REMINDER_DUE)
    details = await session.scalar(
        select(ExceptionDetailsRow).where(ExceptionDetailsRow.ticket_id == EXC_ACTIVE)
    )
    assert details is not None
    details.expires_at = EXPIRES - timedelta(days=2)
    details.reminder_at = details.expires_at - timedelta(days=30)
    await session.flush()
    report = await sweep(session, REMINDER_DUE + timedelta(minutes=5))
    assert report.reminded == [EXC_ACTIVE]


def test_the_periodic_task_is_registered() -> None:
    assert TASK_NAME in app.tasks
    assert any(p.task.name == TASK_NAME for p in app.periodic_registry.periodic_tasks.values())
