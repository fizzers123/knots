"""A throwaway database per test session (pattern of ``apps/api/tests/compliance``).

Each test runs in one rolled-back transaction; demo rows are inserted as the owner, then
the transaction switches to ``SET LOCAL ROLE app_rw`` so row level security applies like in
production. The app decides under the demo's next ``rbac`` version (``config/rbac/next``,
AN-010: without it nobody reads a breach), the shipped ``privacy`` baseline (AN-012) and
the ``compliance`` catalog with demo version 2's three privacy regimes (AN-011). Every
clock is frozen (``caller.now``). Everything is fictional.
"""

import json
import os
import secrets
import shutil
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cache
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

from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.main import create_app
from vibesoar_api.tickets.deps import get_now
from vibesoar_compliance import DEFAULT_DATA_DIR, CatalogCache
from vibesoar_compliance.config.active import use_compliance
from vibesoar_compliance.config.compiled import CompiledCompliance
from vibesoar_compliance.privacy.active import use_privacy
from vibesoar_compliance.privacy.compiler import compile_baseline
from vibesoar_contracts.enums import (
    ActivityKind,
    Capability,
    Classification,
    EdgeKind,
    EntityKind,
    Priority,
    Role,
    TicketType,
    Topic,
)
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActivityEntry,
    AssignmentGroup,
    Edge,
    Entity,
    GroupMember,
    OutboxEvent,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url
from vibesoar_policy.active import use_attributes, use_policy
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import compile_rbac

ROOT = Path(__file__).resolve().parents[4]
NEXT_RBAC = ROOT / "config" / "rbac" / "next"
V2 = ROOT / "config" / "compliance" / "demo-v2"
V3 = ROOT / "config" / "compliance" / "demo-v3"
DEMO_FILE = ROOT / "packages/compliance/tests/data/sec-inc-48213.json"
DISCOVERED = datetime(2026, 10, 27, 7, 42, tzinfo=UTC)
NOW = datetime(2026, 10, 27, 12, 0, tzinfo=UTC)
INCIDENT = "SEC-INC-48213"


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


def dpo(
    user_id: str, team: str, clearance: Classification = Classification.CONFIDENTIAL
) -> Principal:
    return make_principal(user_id, Role.APPROVER, groups=(team,), clearance=clearance)


PRINCIPALS: dict[str, Principal] = {
    "rkeller": make_principal("rkeller", Role.ANALYST_L2, groups=("soc-l2",)),
    "lmeier": make_principal("lmeier", Role.ANALYST_L1, groups=("network-security",)),
    "dpo-ch-1": dpo("dpo-ch-1", "dpo-ch"),
    "dpo-ch-2": dpo("dpo-ch-2", "dpo-ch"),
    "dpo-ch-3": dpo("dpo-ch-3", "dpo-ch"),
    "dpo-eu-1": dpo("dpo-eu-1", "dpo-eu"),
    "dpo-eu-2": dpo("dpo-eu-2", "dpo-eu"),
    "sbrunner": make_principal("sbrunner", Role.APPROVER, groups=("ciso-office",)),
    "aweber": make_principal("aweber", Role.AUDITOR, clearance=Classification.CID),
    "tadmin": make_principal("tadmin", Role.PLATFORM_ADMIN, clearance=Classification.CID),
}


@cache
def next_rbac(replace: tuple[tuple[str, str], ...] = ()) -> CompiledRbac:
    """The demo's next ``rbac`` version; ``replace`` changes ``approvals.yaml`` text."""
    files = {p.stem: p.read_bytes() for p in sorted(NEXT_RBAC.glob("*.yaml"))}
    approvals = files["approvals"].decode()
    for old, new in replace:
        assert old in approvals
        approvals = approvals.replace(old, new, 1)
    files["approvals"] = approvals.encode()
    return compile_rbac(files)


REVEAL_RULE = (
    "    revealByTicketType: # AN-046: the controller's DPO team reveals CID on its own breaches\n"
    "      data_breach: work # only with cid clearance (code: an approver only in a bound group)\n"
)
"""AN-046's rule in ``config/rbac/next/roles.yaml``."""


@cache
def next_rbac_without_reveal() -> CompiledRbac:
    """The analyst version as it was before AN-046 (no ``revealByTicketType``): nobody
    reveals CID on a breach, a bound approver's ``cid`` counts nowhere."""
    files = {p.stem: p.read_bytes() for p in sorted(NEXT_RBAC.glob("*.yaml"))}
    roles = files["roles"].decode()
    assert REVEAL_RULE in roles
    files["roles"] = roles.replace(REVEAL_RULE, "", 1).encode()
    return compile_rbac(files)


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_breaches_{secrets.token_hex(4)}"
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


def _list(document: Json, key: str) -> list[Json]:
    return cast("list[Json]", document[key])


async def _seed(s: AsyncSession) -> None:
    s.add_all(User(id=u, display_name=u.capitalize()) for u in PRINCIPALS)
    s.add_all(
        [
            AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
            AssignmentGroup(
                id="network-security",
                name="Network Security",
                capability=Capability.FIREWALL_POLICY,
            ),
            AssignmentGroup(
                id="dpo-ch",
                name="DPO Switzerland",
                capability=Capability.TICKETING,
                topic=Topic.DATA_PROTECTION,
            ),
            AssignmentGroup(
                id="dpo-eu",
                name="DPO EU",
                capability=Capability.TICKETING,
                topic=Topic.DATA_PROTECTION,
            ),
            AssignmentGroup(id="ciso-office", name="CISO office", capability=Capability.TICKETING),
        ]
    )
    await s.flush()
    members = {
        "soc-l2": ("rkeller",),
        "network-security": ("lmeier",),
        "dpo-ch": ("dpo-ch-1", "dpo-ch-2", "dpo-ch-3"),
        "dpo-eu": ("dpo-eu-1", "dpo-eu-2"),
        "ciso-office": ("sbrunner",),
    }
    s.add_all(GroupMember(group_id=g, user_id=u) for g, users in members.items() for u in users)
    s.add(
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
        )
    )
    document = cast("Json", json.loads(DEMO_FILE.read_text(encoding="utf-8")))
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


@pytest.fixture(scope="session")
def compliance_v3(tmp_path_factory: pytest.TempPathFactory) -> CompiledCompliance:
    """The shipped regimes plus demo version 2's three privacy regimes, with demo version
    3's documents over them (AN-051: ``satisfiedByNotice`` on the data-subject clocks)."""
    target = tmp_path_factory.mktemp("compliance") / "data"
    shutil.copytree(DEFAULT_DATA_DIR, target)
    for path in [*V2.glob("regime-*.yaml"), *V3.glob("regime-*.yaml")]:
        (target / "regimes" / f"{path.stem.removeprefix('regime-')}.yaml").write_bytes(
            path.read_bytes()
        )
    return CompiledCompliance.from_catalog(CatalogCache(target).get())


@pytest.fixture(autouse=True)
def versions(compliance_v3: CompiledCompliance) -> Iterator[None]:
    """The demo's next ``rbac``, the ``privacy`` baseline and compliance with the privacy
    regimes, for the app and for the guard of ``transitionTicket``."""
    rbac = next_rbac()
    with (
        use_policy(rbac.policy),
        use_attributes(rbac.attributes),
        use_privacy(compile_baseline()),
        use_compliance(compliance_v3),
    ):
        yield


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


async def _observe_outbox[T](session: AsyncSession, statement: Select[T]) -> list[T]:
    await session.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
    try:
        return list(await session.scalars(statement))
    finally:
        await session.execute(text("SELECT set_config('vibesoar.system_scope', '', true)"))


async def outbox_count(session: AsyncSession) -> int:
    [count] = await _observe_outbox(session, select(func.count()).select_from(OutboxEvent))
    return int(count)


async def outbox_since(session: AsyncSession, count: int) -> list[OutboxEvent]:
    return await _observe_outbox(
        session, select(OutboxEvent).order_by(OutboxEvent.id).offset(count)
    )
