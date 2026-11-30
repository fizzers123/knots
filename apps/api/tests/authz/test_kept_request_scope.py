"""A request keeps its scope over its own commits, and only for as long as it lasts (FT-080).

``get_authorized_session`` opts in (``apply_row_security(..., keep=True)``): a write after
a mid-request ``commit()`` is still in the person's scope, so the outbox check of migration
0040 takes an event of a confidential ticket in the person's name. When the request ends,
on success and on error, the kept scope ends with it: a Session used again afterwards (the
test harnesses share one between requests and their set-up) starts unscoped.
``kernel.db.get_session`` ends it too.

The database tests run on a fresh migrated database from VIBESOAR_TEST_DATABASE_URL, else
VIBESOAR_DATABASE_URL (``.env``). Without a reachable server they skip, unless
VIBESOAR_REQUIRE_DB=1 (set in CI).
"""

import os
import secrets
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from typing import Annotated

import httpx
import psycopg
import pytest
from fastapi import Depends, FastAPI, HTTPException
from psycopg import sql
from sqlalchemy import Connection, event, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.orm import Session, SessionTransaction

from vibesoar_api.authz import get_authorized_session
from vibesoar_api.kernel import db as kernel_db
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.events import emit
from vibesoar_api.kernel.principal import Principal, get_principal
from vibesoar_contracts.enums import Classification, Role
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.models import OutboxEvent
from vibesoar_db.outbox import ACTOR_SETTING
from vibesoar_db.rls import (
    MAX_CLASSIFICATION,
    SYSTEM_SCOPE,
    TICKET_GRANTS,
    keep_scope,
    kept_scope,
)
from vibesoar_db.settings import DbSettings

CONFIDENTIAL = "SEC-INC-10002"
PERSON = Principal(
    user_id="rkeller",
    display_name="R. Keller",
    roles=frozenset({Role.ANALYST_L2}),
    max_classification=Classification.CONFIDENTIAL,
)
SETTINGS = (MAX_CLASSIFICATION, TICKET_GRANTS, SYSTEM_SCOPE, ACTOR_SETTING)
UNSCOPED: dict[str, str | None] = dict.fromkeys(SETTINGS)


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


@pytest.fixture(scope="module")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_reqscope_{secrets.token_hex(4)}"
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
        with psycopg.connect(url, autocommit=True) as owner:
            owner.execute(
                "INSERT INTO assignment_groups (id, name, capability) "
                "VALUES ('soc-l2', 'SOC L2', 'detection')"
            )
            owner.execute(
                "INSERT INTO tickets (id, type, title, state, priority, classification,"
                " assignment_group_id) VALUES (%s, 'incident', 'Test', 'new', 'high',"
                " 'confidential', 'soc-l2')",
                (CONFIDENTIAL,),
            )
        yield url
    finally:
        with psycopg.connect(server, autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def _as_app_role(_s: Session, _t: SessionTransaction, connection: Connection) -> None:
    """Every transaction as ``app_rw``, like the API's login (RLS binds it)."""
    connection.execute(text("SET LOCAL ROLE app_rw"))


@pytest.fixture
async def engine(database_url: str) -> AsyncIterator[AsyncEngine]:
    engine = async_engine(database_url)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def session(engine: AsyncEngine) -> AsyncIterator[AsyncSession]:
    """One Session for the requests and the test's own checks, as the harnesses share."""
    async with AsyncSession(engine, expire_on_commit=False) as s:
        event.listen(s.sync_session, "after_begin", _as_app_role)
        yield s


async def _settings(session: AsyncSession) -> dict[str, str | None]:
    found: dict[str, str | None] = {}
    for name in SETTINGS:
        value = await session.scalar(select(func.current_setting(name, True)))
        found[name] = value if isinstance(value, str) and value else None
    return found


@pytest.fixture
def app(session: AsyncSession) -> FastAPI:
    application = FastAPI()

    @application.post("/probe")
    async def probe(
        db: Annotated[AsyncSession, Depends(get_authorized_session, scope="function")],
        fail: bool = False,
    ) -> dict[str, str | None]:
        """A route that commits before it goes on (FT-002); its later flush would be
        refused by the outbox check if the scope were lost."""
        await db.commit()
        emit(
            db,
            event_type="ticket.commented",
            aggregate_type="ticket",
            aggregate_id=CONFIDENTIAL,
            actor_id=PERSON.user_id,
        )
        await db.flush()
        after_commit = await _settings(db)
        if fail:
            raise HTTPException(status_code=409, detail="refused after the commit")
        return after_commit

    async def shared() -> AsyncIterator[AsyncSession]:
        """A harness that never ends the kept scope itself: the request path must."""
        try:
            yield session
            await session.commit()
        except BaseException:
            await session.rollback()
            raise

    application.dependency_overrides[get_session] = shared
    application.dependency_overrides[get_principal] = lambda: PERSON
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
        yield http


async def _events(engine: AsyncEngine) -> list[tuple[str, str | None]]:
    """The ``ticket.commented`` events, read in system scope as the outbox consumer does."""
    async with AsyncSession(engine) as s, s.begin():
        await s.execute(text("SET LOCAL ROLE app_rw"))
        await s.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        rows = await s.execute(
            select(OutboxEvent.aggregate_id, OutboxEvent.actor_id)
            .where(OutboxEvent.event_type == "ticket.commented")
            .order_by(OutboxEvent.id)
        )
        return [(str(aggregate), actor) for aggregate, actor in rows]


async def test_a_request_keeps_its_scope_after_a_commit_and_drops_it_at_its_end(
    client: httpx.AsyncClient, session: AsyncSession, engine: AsyncEngine
) -> None:
    before = len(await _events(engine))
    response = await client.post("/probe")
    assert response.status_code == 200
    assert response.json() == {
        MAX_CLASSIFICATION: "confidential",
        TICKET_GRANTS: None,
        SYSTEM_SCOPE: None,
        ACTOR_SETTING: "rkeller",
    }, "after the mid-request commit: still the person"
    assert (await _events(engine))[before:] == [(CONFIDENTIAL, "rkeller")]
    assert kept_scope(session) is None
    async with session.begin():
        assert await _settings(session) == UNSCOPED, "the same Session after the request"
        assert await session.scalar(text("SELECT count(*) FROM tickets")) == 0


async def test_a_failed_request_drops_its_kept_scope_too(
    client: httpx.AsyncClient, session: AsyncSession, engine: AsyncEngine
) -> None:
    before = len(await _events(engine))
    response = await client.post("/probe", params={"fail": "true"})
    assert response.status_code == 409
    assert (await _events(engine))[before:] == [], "rolled back with the request"
    assert kept_scope(session) is None
    async with session.begin():
        assert await _settings(session) == UNSCOPED


async def test_set_up_after_a_request_appends_in_another_name(
    client: httpx.AsyncClient, session: AsyncSession
) -> None:
    """The harness case of the FT-080 rework: set-up after a request appends in another
    actor's name (a ticket-less CLI event), which a scope kept beyond the request refused."""
    assert (await client.post("/probe")).status_code == 200
    async with session.begin():
        emit(
            session,
            event_type="config.break_glass",
            aggregate_type="config_version",
            aggregate_id="rbac:1",
            actor_id="os:operator",
        )
        await session.flush()


async def test_the_kernel_session_ends_a_kept_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    """``kernel.db.get_session`` ends what its request kept, on success and on error. The
    engine is never connected: nothing runs on the session."""
    engine = create_async_engine("postgresql+psycopg://nobody@127.0.0.1:9/none")
    monkeypatch.setattr(kernel_db, "_engine", engine)
    person = {MAX_CLASSIFICATION: "confidential", ACTOR_SETTING: "rkeller"}
    request_session = asynccontextmanager(get_session)
    try:
        async with request_session() as done:
            keep_scope(done, person)
        assert kept_scope(done) is None

        kept: list[AsyncSession] = []

        async def failing_route() -> None:
            async with request_session() as failed:
                keep_scope(failed, person)
                kept.append(failed)
                raise RuntimeError("the route failed")

        with pytest.raises(RuntimeError):
            await failing_route()
        assert [kept_scope(s) for s in kept] == [None]
    finally:
        await engine.dispose()
