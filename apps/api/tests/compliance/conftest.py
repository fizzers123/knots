"""A throwaway database per test session (pattern of ``packages/db/tests/conftest.py``).

Each test runs in one rolled-back transaction. Demo rows are inserted as the database
owner, then the transaction switches to ``SET LOCAL ROLE app_rw``, so every request runs
as a non-owner and row level security applies like in production. The SEC-INC-48213
graph comes from ``packages/compliance/tests/data/sec-inc-48213.json`` (fictional), plus a
``cid`` entity that must never reach a draft.
"""

import json
import os
import secrets
import shutil
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

import httpx
import psycopg
import pytest
from fastapi import FastAPI
from psycopg import sql
from sqlalchemy import Select, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.compliance.catalog import catalog_from, get_catalog
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_compliance import DEFAULT_DATA_DIR, Catalog, CatalogCache
from vibesoar_contracts.enums import (
    ActionRunStatus,
    ActivityKind,
    Capability,
    Classification,
    ContextSectionKind,
    ContextStatus,
    EdgeKind,
    EntityKind,
    Priority,
    Role,
    TicketType,
)
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActionRun,
    ActivityEntry,
    AssignmentGroup,
    ContextSection,
    Edge,
    Entity,
    GroupMember,
    OutboxEvent,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url

NOW = datetime(2026, 10, 30, 9, 0, tzinfo=UTC)
DISCOVERED = datetime(2026, 10, 27, 7, 42, tzinfo=UTC)
INCIDENT = "SEC-INC-48213"
CID_INCIDENT = "SEC-INC-47702"
OLD_INCIDENT = "SEC-INC-47001"
FW_REQ = "FW-REQ-31402"
DEMO_FILE = Path(__file__).parents[4] / "packages/compliance/tests/data/sec-inc-48213.json"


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
    "rkeller": make_principal(
        "rkeller", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
    ),
    "skaufmann": make_principal(
        "skaufmann", Role.INCIDENT_RESPONDER, groups=("soc-l2",), clearance=Classification.CID
    ),
    "lmeier": make_principal("lmeier", Role.ANALYST_L1, groups=("network-security",)),
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN, clearance=Classification.CID),
    "newcomer": make_principal(
        "newcomer", Role.ANALYST_L2, groups=("soc-l2",), clearance=Classification.CONFIDENTIAL
    ),
}
"""``newcomer`` is not in the users table; recording a submission adds it."""


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_compliance_{secrets.token_hex(4)}"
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


type Json = dict[str, object]


def demo() -> Json:
    return cast("Json", json.loads(DEMO_FILE.read_text(encoding="utf-8")))


def _list(document: Json, key: str) -> list[Json]:
    return cast("list[Json]", document[key])


async def _seed(s: AsyncSession) -> None:
    s.add_all(User(id=u, display_name=u.capitalize()) for u in PRINCIPALS if u != "newcomer")
    s.add_all(
        [
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(
                id="network-security",
                name="Network Security",
                capability=Capability.FIREWALL_POLICY,
            ),
        ]
    )
    await s.flush()
    s.add_all(
        [
            GroupMember(group_id="soc-l2", user_id="rkeller"),
            GroupMember(group_id="soc-l2", user_id="skaufmann"),
            GroupMember(group_id="network-security", user_id="lmeier"),
        ]
    )
    s.add_all(
        [
            Ticket(
                id=INCIDENT,
                type=TicketType.INCIDENT,
                title="Credential stealer on LAPTOP-ZH-0412, contained by Defender",
                state="contained",
                priority=Priority.HIGH,
                classification=Classification.CONFIDENTIAL,
                assignment_group_id="soc-l2",
                assignee_id="rkeller",
                discovered_at=DISCOVERED,
                created_at=datetime(2026, 10, 27, 7, 45, tzinfo=UTC),
            ),
            Ticket(
                id=CID_INCIDENT,
                type=TicketType.INCIDENT,
                title="Client statement sent to the wrong recipient",
                description_md="Client Example Muster, account 0000-0000.",
                state="in_progress",
                priority=Priority.MEDIUM,
                classification=Classification.CID,
                cid_fields=["descriptionMd"],
                assignment_group_id="soc-l2",
                created_at=datetime(2026, 10, 29, 13, tzinfo=UTC),
            ),
            Ticket(
                id=OLD_INCIDENT,
                type=TicketType.INCIDENT,
                title="Old phishing wave",
                state="resolved",
                priority=Priority.LOW,
                classification=Classification.INTERNAL,
                assignment_group_id="soc-l2",
                created_at=datetime(2026, 10, 29, 8, tzinfo=UTC),
            ),
            Ticket(
                id=FW_REQ,
                type=TicketType.FIREWALL_REQUEST,
                title="Finance clients to Srv-Finance SMB",
                state="open",
                priority=Priority.MEDIUM,
                classification=Classification.INTERNAL,
                assignment_group_id="network-security",
                created_at=datetime(2026, 10, 1, 7, tzinfo=UTC),
            ),
        ]
    )
    document = demo()
    for item in _list(document, "entities"):
        s.add(
            Entity(
                id=str(item["id"]),
                kind=EntityKind(str(item["kind"])),
                display_name=str(item["displayName"]),
                attributes=cast("Json", item["attributes"]),
                sources=cast("list[str]", item["sources"]),
            )
        )
    await s.flush()
    for item in _list(document, "edges"):
        s.add(
            Edge(
                from_id=str(item["from"]),
                to_id=str(item["to"]),
                kind=EdgeKind(str(item["kind"])),
                sources=cast("list[str]", item["sources"]),
            )
        )
    for ref in (
        "device:laptop-zh-0412",
        "ip:203.0.113.47",
        "user:jmeier",
        "mail:7f3c2a91-4b6e-4d1a-9c55-2e8f0b6d4a13",
    ):
        s.add(
            ActivityEntry(
                ticket_id=INCIDENT,
                kind=ActivityKind.SYSTEM,
                text_md="Defender linked an entity",
                entity_ref=ref,
                classification=Classification.CONFIDENTIAL,
                created_at=DISCOVERED,
            )
        )
    for index, item in enumerate(_list(document, "measures")):
        finished = item["finishedAt"]
        s.add(
            ActionRun(
                action_id=str(item["actionId"]),
                ticket_id=INCIDENT,
                targets=cast("list[str]", item["targets"]),
                status=ActionRunStatus(str(item["status"])),
                requested_by="rkeller",
                idempotency_key=f"compliance-test-{index}",
                finished_at=None if finished is None else datetime.fromisoformat(str(finished)),
            )
        )
    s.add(
        ContextSection(
            ticket_id=INCIDENT,
            kind=ContextSectionKind.ENDPOINT,
            status=ContextStatus.OK,
            source="defender-endpoint",
            data={"isolated": True},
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
    principal: Principal = field(default_factory=lambda: PRINCIPALS["rkeller"])
    now: datetime = NOW

    def use(self, name: str) -> None:
        self.principal = PRINCIPALS[name]


@pytest.fixture
def caller() -> Caller:
    return Caller()


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    """A writable copy of the shipped regime data, served by the app under test."""
    target = tmp_path / "compliance-data"
    shutil.copytree(DEFAULT_DATA_DIR, target)
    return target


@pytest.fixture
def app(session: AsyncSession, caller: Caller, data_dir: Path) -> FastAPI:
    application = create_app()
    cache = CatalogCache(data_dir)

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

    def catalog() -> Catalog:
        return catalog_from(cache)

    application.dependency_overrides[get_session] = per_request
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[get_catalog] = catalog
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


@pytest.fixture
async def anonymous(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    del app.dependency_overrides[get_principal]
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
