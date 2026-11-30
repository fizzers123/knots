"""Shared helpers: a small app with the security module installed, fake probe and clock,
and throwaway PostgreSQL databases (pattern of ``packages/db/tests/conftest.py``)."""

import os
import secrets
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import psycopg
import pytest
from fastapi import FastAPI, Response
from psycopg import sql
from sqlalchemy.engine import make_url
from starlette.types import ASGIApp, Receive, Scope, Send

from vibesoar_api.health import router as health_router
from vibesoar_api.kernel.errors import install_error_handlers
from vibesoar_api.kernel.principal import Principal
from vibesoar_api.security import DbRolePosture, SecuritySettings, Violation, install
from vibesoar_db.migrate import upgrade
from vibesoar_db.settings import DbSettings

REPO = Path(__file__).resolve().parents[4]
WEB = "http://127.0.0.1:5173"
EVIL = "https://evil.example"

type Conn = psycopg.Connection[tuple[object, ...]]


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass
class FakeProbe:
    posture: DbRolePosture = field(default_factory=lambda: DbRolePosture(role="vibesoar_api"))
    calls: int = 0

    async def __call__(self) -> DbRolePosture:
        self.calls += 1
        return self.posture


SAFE = DbRolePosture(role="vibesoar_api")
OWNER = DbRolePosture(
    role="vibesoar", violations=frozenset({Violation.SUPERUSER, Violation.TABLE_OWNER})
)
UNREACHABLE = DbRolePosture(role=None, error="OperationalError")


TEST_USER_HEADER = b"x-test-user"
PRODUCTION: dict[str, object] = {
    "environment": "production",
    "auth_web_base_url": "https://soar.bank.example",
    "security_allowed_hosts": ["testserver"],
    "trusted_proxies": ["192.0.2.1"],
}


class FakeSessionMiddleware:
    """Stands in for the auth session middleware: ``x-test-user`` resolves a principal."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        for key, value in scope.get("headers", ()):
            if key == TEST_USER_HEADER:
                user = bytes(value).decode()
                state = scope.setdefault("state", {})
                state["principal"] = Principal(user_id=user, display_name=user, roles=frozenset())
        await self.app(scope, receive, send)


def settings(**values: object) -> SecuritySettings:
    base: dict[str, object] = {"auth_web_base_url": WEB}
    return SecuritySettings.model_validate(base | values)


def build_app(
    config: SecuritySettings | None = None,
    probe: FakeProbe | None = None,
    clock: FakeClock | None = None,
) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None)
    install_error_handlers(app)
    app.include_router(health_router)

    @app.get("/api/v1/things")
    async def list_things() -> dict[str, bool]:
        return {"ok": True}

    @app.post("/api/v1/things")
    async def create_thing() -> dict[str, bool]:
        return {"ok": True}

    @app.delete("/api/v1/things/{thing_id}")
    async def delete_thing(thing_id: int) -> dict[str, int]:
        return {"deleted": thing_id}

    @app.get("/api/v1/auth/ping")
    async def auth_ping() -> dict[str, bool]:
        return {"ok": True}

    @app.get("/api/v1/cached")
    async def cached(response: Response) -> dict[str, bool]:
        response.headers["Cache-Control"] = "private, max-age=5"
        response.headers["Content-Security-Policy"] = "default-src *"
        response.headers["X-Powered-By"] = "leaky/1.0"
        return {"ok": True}

    @app.get("/api/v1/boom")
    async def boom() -> None:
        raise RuntimeError("password=hunter2 at /srv/app/secret.py line 42")

    app.add_middleware(FakeSessionMiddleware)
    install(app, config or settings(), probe=probe or FakeProbe(), clock=clock or FakeClock())
    return app


def server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture(scope="module")
def database_url() -> Iterator[str]:
    """A migrated throwaway database per test module."""
    server = server_url()
    name = f"vibesoar_test_security_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(libpq(server), autocommit=True, connect_timeout=3)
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
        with psycopg.connect(libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


@dataclass
class LoginRoles:
    """Creates cluster-wide login roles with random names and passwords, drops them after."""

    database_url: str
    created: list[str] = field(default_factory=list)

    def create(self, options: str = "", member_of: tuple[str, ...] = ()) -> str:
        name = f"vs040_{secrets.token_hex(4)}"
        password = secrets.token_urlsafe(18)
        with psycopg.connect(libpq(self.database_url), autocommit=True) as conn:
            conn.execute(
                sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} " + options).format(
                    sql.Identifier(name), sql.Literal(password)
                )
            )
            self.created.append(name)
            for group in member_of:
                conn.execute(
                    sql.SQL("GRANT {} TO {}").format(sql.Identifier(group), sql.Identifier(name))
                )
        return (
            make_url(self.database_url)
            .set(username=name, password=password)
            .render_as_string(hide_password=False)
        )

    def cleanup(self) -> None:
        with psycopg.connect(libpq(self.database_url), autocommit=True) as conn:
            for name in self.created:
                conn.execute(sql.SQL("DROP OWNED BY {}").format(sql.Identifier(name)))
                conn.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(name)))


@pytest.fixture
def login_roles(database_url: str) -> Iterator[LoginRoles]:
    roles = LoginRoles(database_url)
    yield roles
    roles.cleanup()
