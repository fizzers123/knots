"""A throwaway database per test session, migrated to head, with one work item per
classification. Each test adds its own comment and files, so tests share the database
without seeing each other's rows.

Rows are inserted as the owner (the development login); the scan runs as ``app_rw`` in
system scope, like the worker in production (``vibesoar_db.rls.system_sessions`` on the
``vibesoar_app`` login). The server comes from VIBESOAR_TEST_DATABASE_URL, else
VIBESOAR_DATABASE_URL (``.env``). Without a reachable server the tests skip, unless
VIBESOAR_REQUIRE_DB=1 (set in CI).
"""

import hashlib
import os
import secrets
from collections.abc import AsyncIterator, Awaitable, Iterator
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

import psycopg
import pytest
from psycopg import sql
from sqlalchemy import Connection, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session, SessionTransaction

from vibesoar_contracts.activity import AttachmentKind, AttachmentMediaType, AttachmentScanStatus
from vibesoar_contracts.enums import ActivityKind, Capability, Classification, Priority, TicketType
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import ActivityEntry, AssignmentGroup, CommentAttachment, Ticket, User
from vibesoar_db.rls import SYSTEM_SCOPE_SQL
from vibesoar_db.settings import DbSettings

AUTHOR = "rkeller"
INTERNAL = "SEC-INC-48990"
CID = "SEC-INC-48991"
FILE_NAME = "quarterly-findings-report.pdf"
"""A file name that must never reach an event, a log line or a note."""
PDF = b"%PDF-1.7\n%fictional demo report\n1 0 obj\n<<>>\nendobj\n%%EOF\n"


def eicar() -> bytes:
    """The EICAR test string, assembled at run time so no file in the repository is one."""
    pieces = ["X5O!P%@AP[4", "\\PZX54(P^)7CC)7}$", "EICAR-STANDARD-ANTIVIRUS-", "TEST-FILE!$H+H*"]
    return "".join(pieces).encode("ascii")


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_attachment_scans_{secrets.token_hex(4)}"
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
def psycopg_url(database_url: str) -> str:
    return make_url(database_url).set(drivername="postgresql").render_as_string(hide_password=False)


class WorkerSession(Session):
    """Every transaction as ``app_rw`` in system scope: the worker's rights, no more."""


@event.listens_for(WorkerSession, "after_begin")
def _as_worker(session: Session, transaction: SessionTransaction, connection: Connection) -> None:
    connection.execute(text("SET LOCAL ROLE app_rw"))
    connection.execute(SYSTEM_SCOPE_SQL)


@dataclass(frozen=True)
class Sessions:
    owner: async_sessionmaker[AsyncSession]
    """The test's own view: inserts fixtures and reads everything."""
    worker: async_sessionmaker[AsyncSession]
    """What the scan gets."""


_seeded: set[str] = set()


async def _seed_once(owner: async_sessionmaker[AsyncSession], url: str) -> None:
    if url in _seeded:
        return
    async with owner() as session, session.begin():
        session.add(User(id=AUTHOR, display_name="Reto Keller"))
        session.add(AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION))
        await session.flush()
        for ticket_id, classification in (
            (INTERNAL, Classification.INTERNAL),
            (CID, Classification.CID),
        ):
            session.add(
                Ticket(
                    id=ticket_id,
                    type=TicketType.INCIDENT,
                    title="Fixture incident",
                    state="in_progress",
                    priority=Priority.HIGH,
                    classification=classification,
                    assignment_group_id="soc-l2",
                )
            )
    _seeded.add(url)


@pytest.fixture
async def sessions(database_url: str) -> AsyncIterator[Sessions]:
    engine = async_engine(database_url)
    owner = async_sessionmaker(engine, expire_on_commit=False)
    await _seed_once(owner, database_url)
    yield Sessions(
        owner=owner,
        worker=async_sessionmaker(engine, expire_on_commit=False, sync_session_class=WorkerSession),
    )
    await engine.dispose()


class AddFile(Protocol):
    def __call__(
        self,
        content: bytes = PDF,
        *,
        ticket_id: str = INTERNAL,
        kind: AttachmentKind = AttachmentKind.DOCUMENT,
        media_type: AttachmentMediaType = AttachmentMediaType.PDF,
        status: AttachmentScanStatus = AttachmentScanStatus.SCANNING,
        width: int | None = None,
        height: int | None = None,
    ) -> Awaitable[UUID]: ...


@pytest.fixture
def add_file(sessions: Sessions) -> AddFile:
    """A new comment on the work item with one file; returns the file's id."""

    async def add(
        content: bytes = PDF,
        *,
        ticket_id: str = INTERNAL,
        kind: AttachmentKind = AttachmentKind.DOCUMENT,
        media_type: AttachmentMediaType = AttachmentMediaType.PDF,
        status: AttachmentScanStatus = AttachmentScanStatus.SCANNING,
        width: int | None = None,
        height: int | None = None,
    ) -> UUID:
        async with sessions.owner() as session, session.begin():
            ticket = await session.get(Ticket, ticket_id)
            assert ticket is not None
            entry = ActivityEntry(
                ticket_id=ticket_id,
                kind=ActivityKind.COMMENT,
                actor_id=AUTHOR,
                text_md="See the attached report.",
                classification=ticket.classification,
            )
            session.add(entry)
            await session.flush()
            row = CommentAttachment(
                ticket_id=ticket_id,
                entry_id=entry.id,
                file_name=FILE_NAME,
                media_type=media_type,
                kind=kind,
                size_bytes=len(content),
                sha256=hashlib.sha256(content).hexdigest(),
                width=width,
                height=height,
                scan_status=status,
                content=content,
                created_by=AUTHOR,
            )
            session.add(row)
            await session.flush()
            return row.id

    return add
