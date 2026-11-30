"""A signed-in browser against a throwaway PostgreSQL: role activation end to end.

The fake IdP of ``fakes.py`` signs the tokens; the activation rows, their outbox events
and the audit chain live in a scratch database migrated to head. Every transaction of the
store and of the request runs ``SET LOCAL ROLE app_rw``, as the API's login does, so the
column grants and the trigger of migration 0016 apply.
"""

import os
import secrets
import uuid
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Annotated

import httpx
import psycopg
import pytest
from fastapi import Depends, FastAPI
from psycopg import sql
from sqlalchemy import Connection, Engine, event, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.orm import Session, SessionTransaction
from sqlalchemy.pool import NullPool

from vibesoar_api.activity.service import record_cid_read
from vibesoar_api.auth import AuthRuntime, install
from vibesoar_api.auth import router as auth_router
from vibesoar_api.auth.activations import DbRoleActivationStore
from vibesoar_api.auth.directory import DbRoleDirectory
from vibesoar_api.auth.oidc import OidcClient
from vibesoar_api.auth.sessions import InMemoryPendingLoginStore, InMemorySessionStore
from vibesoar_api.authz import apply_row_security
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.errors import install_error_handlers
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_api.roles import router as roles_router
from vibesoar_audit.writer import append_all
from vibesoar_contracts.enums import Capability, Classification, Priority, TicketType
from vibesoar_contracts.org import Session as SessionContract
from vibesoar_db.engine import sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import (
    ActivityEntry,
    AssignmentGroup,
    AuditRecord,
    GroupMember,
    Ticket,
    User,
)
from vibesoar_db.settings import DbSettings, sqlalchemy_url

from .fakes import FakeClock, FakeIdp, Harness, RecordingSink, make_settings

INCIDENT = "SEC-INC-48213"
HIDDEN = "SEC-INC-48240"
"""A SOC L1 case rkeller does not work (not his team, not assigned)."""
STEP_UP = "/api/v1/auth/step-up"

RKELLER: dict[str, object] = {
    "preferred_username": "rkeller",
    "name": "R. Keller",
    "roles": ["employee", "analyst_l1", "analyst_l2", "incident_responder", "offline_access"],
    "groups": ["soc-l2"],
    "knots_default_role": "analyst_l2",
}
MSTEINER: dict[str, object] = {
    "sub": "6f1d2c7e-0000-4000-8000-00000000a002",
    "preferred_username": "msteiner",
    "name": "M. Steiner",
    "roles": ["approver", "auditor"],
    "groups": ["network-security"],
    "knots_default_role": "approver",
}
ADMIN: dict[str, object] = {
    "sub": "6f1d2c7e-0000-4000-8000-00000000a003",
    "preferred_username": "admin1",
    "name": "Platform Admin",
    "roles": ["platform_admin"],
    "groups": ["platform"],
    "clearance": "internal",
}


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="session")
def roles_database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_roles_{secrets.token_hex(4)}"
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
        _seed(sync_engine(url))
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _seed(engine: Engine) -> None:
    created = datetime(2026, 10, 29, 7, tzinfo=UTC)
    with Session(engine) as s, s.begin():
        s.add_all(User(id=u, display_name=u) for u in ("rkeller", "msteiner", "avogel"))
        s.add_all(
            [
                AssignmentGroup(id="soc-l2", name="SOC L2", capability=Capability.DETECTION),
                AssignmentGroup(id="soc-l1", name="SOC L1", capability=Capability.DETECTION),
            ]
        )
        s.flush()
        s.add(GroupMember(group_id="soc-l2", user_id="rkeller"))
        for ticket_id, group, assignee in (
            (INCIDENT, "soc-l2", "rkeller"),
            (HIDDEN, "soc-l1", None),
        ):
            s.add(
                Ticket(
                    id=ticket_id,
                    type=TicketType.INCIDENT,
                    title="Malware contained",
                    state="in_progress",
                    priority=Priority.HIGH,
                    classification=Classification.CONFIDENTIAL,
                    assignment_group_id=group,
                    assignee_id=assignee,
                    created_at=created,
                )
            )
    engine.dispose()


@dataclass
class RolesWorld:
    """One browser (``harness``) and the database behind it."""

    harness: Harness
    engine: Engine
    db: AsyncEngine
    start_seq: int = 0
    """Audit records of earlier tests stay (the trail is append-only): ignore them."""
    app: FastAPI | None = None
    claims: dict[str, object] = field(default_factory=lambda: dict(RKELLER))

    @property
    def client(self) -> httpx.AsyncClient:
        return self.harness.client

    @asynccontextmanager
    async def second_browser(self) -> AsyncIterator["RolesWorld"]:
        """The same person (or another) in a second browser: own cookies, same API."""
        assert self.app is not None
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.app),
            base_url="https://testserver",
            follow_redirects=False,
        ) as client:
            h = self.harness
            yield RolesWorld(
                Harness(client, h.idp, h.clock, h.sink, h.runtime),
                self.engine,
                self.db,
                self.start_seq,
                self.app,
                dict(self.claims),
            )

    async def login(self, claims: dict[str, object] | None = None) -> httpx.Response:
        if claims is not None:
            self.claims = dict(claims)
        response = await self.harness.login(self.claims)
        assert response.status_code == 303, response.text
        return response

    async def step_up(self) -> None:
        self.harness.clock.advance(seconds=5)
        response = await self.harness.login(self.claims, path=STEP_UP, returnTo="/")
        assert response.status_code == 303, response.text

    async def work_as(self, role: str) -> None:
        """Activates a step-up role as a person does (AN-045: none opens by default)."""
        await self.step_up()
        response = await self.activate(role)
        assert response.status_code == 200, response.text

    async def me(self) -> SessionContract:
        """``getMe``, validated against the contract."""
        response = await self.client.get("/api/v1/me")
        assert response.status_code == 200, response.text
        return SessionContract.model_validate_json(response.content)

    async def roles(self) -> list[str]:
        response = await self.client.get("/probe/roles")
        assert response.status_code == 200, response.text
        roles = response.json()["roles"]
        assert isinstance(roles, list)
        return [str(r) for r in roles]

    async def activate(self, role: str, **body: object) -> httpx.Response:
        payload: dict[str, object] = {"role": role, "justification": "Covering the late shift"}
        return await self.client.post("/api/v1/me/roles", json=payload | body)

    def drain(self) -> int:
        with Session(self.engine) as s, s.begin():
            return append_all(s)

    def audit(self, prefix: str = "") -> list[AuditRecord]:
        self.drain()
        with Session(self.engine) as s:
            rows = s.scalars(
                select(AuditRecord)
                .where(AuditRecord.action.startswith(prefix), AuditRecord.seq > self.start_seq)
                .order_by(AuditRecord.seq)
            )
            return list(rows)


def _as_app_role(
    _session: Session, transaction: SessionTransaction, connection: Connection
) -> None:
    """Every transaction of a request as ``app_rw``, as the API's login always is. A
    session-level ``SET ROLE`` ended with the first commit (``NullPool``: the next
    transaction gets a new connection), and the rest of the request then ran as the test
    server's login, past row level security and the outbox check (FT-080)."""
    if not transaction.nested:
        connection.execute(text("SET LOCAL ROLE app_rw"))


def _app(runtime: AuthRuntime, db: AsyncEngine) -> FastAPI:
    app = FastAPI()
    install_error_handlers(app)
    app.include_router(auth_router)
    app.include_router(roles_router)

    async def session_override() -> AsyncIterator[AsyncSession]:
        async with AsyncSession(db, expire_on_commit=False) as s:
            event.listen(s.sync_session, "after_begin", _as_app_role)
            try:
                yield s
                await s.commit()
            except BaseException:
                await s.rollback()
                raise

    app.dependency_overrides[get_session] = session_override

    @app.get("/probe/roles")
    async def probe_roles(
        principal: Annotated[Principal, Depends(get_principal)],
    ) -> dict[str, list[str]]:
        return {"roles": sorted(principal.roles)}

    @app.post("/probe/change")
    async def probe_change(
        principal: Annotated[Principal, Depends(get_principal)],
        s: Annotated[AsyncSession, Depends(get_session)],
    ) -> dict[str, str]:
        """Any module's event: it must record the caller's active roles."""
        emit(
            s,
            event_type="probe.changed",
            aggregate_type="probe",
            aggregate_id="1",
            actor_id=principal.user_id,
        )
        return {"ok": "yes"}

    @app.post("/probe/cid-read")
    async def probe_cid_read(
        principal: Annotated[Principal, Depends(get_principal)],
        s: Annotated[AsyncSession, Depends(get_session)],
    ) -> dict[str, str]:
        """The activity module's audited CID read (review RR-4), in the reader's scope as
        ``list_activity`` reads it (the outbox takes the ticket's event only then, 0040)."""
        await apply_row_security(s, principal)
        entry = ActivityEntry(id=uuid.uuid4(), classification=Classification.CID)
        await record_cid_read(s, Ticket(id=INCIDENT), principal, [entry])
        return {"ok": "yes"}

    install(app, runtime)
    return app


def _forget_earlier_tests(s: Session) -> None:
    """Activations of earlier tests go (the owner may delete); their events are chained.
    The directory goes back to as seeded: roles that earlier sign-ins synced go (RR-3)."""
    s.execute(text("DELETE FROM role_activations"))
    s.execute(text("UPDATE users SET roles = '{}', roles_synced_at = NULL"))
    s.execute(text("DELETE FROM users WHERE id NOT IN ('rkeller', 'msteiner', 'avogel')"))


@pytest.fixture
async def world(roles_database_url: str) -> AsyncIterator[RolesWorld]:
    db = create_async_engine(sqlalchemy_url(roles_database_url), poolclass=NullPool)

    @asynccontextmanager
    async def transaction() -> AsyncIterator[AsyncSession]:
        async with AsyncSession(db, expire_on_commit=False) as s, s.begin():
            await s.execute(text("SET LOCAL ROLE app_rw"))
            yield s

    clock = FakeClock()
    idp = FakeIdp(clock)
    settings = make_settings()
    sink = RecordingSink()
    runtime = AuthRuntime(
        settings=settings,
        oidc=OidcClient(settings, transport=httpx.MockTransport(idp.handle)),
        sessions=InMemorySessionStore(),
        pending=InMemoryPendingLoginStore(ttl=timedelta(minutes=10), max_items=100),
        events=sink,
        clock=clock,
        activations=DbRoleActivationStore(transaction=transaction),
        directory=DbRoleDirectory(transaction=transaction),
    )
    engine = sync_engine(roles_database_url)
    with Session(engine) as s, s.begin():
        _forget_earlier_tests(s)
        append_all(s)
        start_seq = s.scalar(select(func.coalesce(func.max(AuditRecord.seq), 0))) or 0
    app = _app(runtime, db)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="https://testserver",
        follow_redirects=False,
    ) as client:
        yield RolesWorld(Harness(client, idp, clock, sink, runtime), engine, db, start_seq, app)
    await db.dispose()
    engine.dispose()
