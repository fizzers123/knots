"""The kernel host's test world (NB-014): notebooks of the kernel kinds, hosts with fast
settings, real sandboxed kernels, and a throwaway database for the leases.

The kernels are real: ``python -I -m knots.sandbox kernel`` with Landlock, seccomp and the
empty environment, as in production. Tests that need them skip only where the sandbox
cannot run at all (not Linux x86-64, or Landlock below ABI 6); the database tests skip
without a reachable server unless VIBESOAR_REQUIRE_DB=1 (CI), as everywhere.
"""

import json
import os
import platform
import secrets
import sys
import time
from collections.abc import AsyncIterator, Callable, Iterator
from typing import Final, Protocol

import psycopg
import pytest
from knots.sandbox import landlock_abi
from psycopg import sql
from pydantic import JsonValue
from sqlalchemy import event
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings
from vibesoar_worker.kernels.host import KernelHost, PortFactory, default_ports
from vibesoar_worker.kernels.lease import Leases, LocalLeases
from vibesoar_worker.kernels.settings import KernelSettings
from vibesoar_worker.kernels.spec import KernelSpec, StaticCatalog
from vibesoar_worker.kernels.tick import Fetched, JsonObject, TickPort

Sessions = async_sessionmaker[AsyncSession]
MARKER: Final = "ZH-MARKER-4711"
"""A value that must never reach a log line, a summary or an error code."""


def sandbox_available() -> bool:
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        return landlock_abi() >= 6
    except OSError:
        return False


needs_sandbox = pytest.mark.skipif(
    not sandbox_available(), reason="long-lived kernels need Linux x86-64 with Landlock ABI 6"
)

INTAKE_REQUESTS: Final[JsonObject] = {
    "alerts": {"effect": "read", "method": "GET", "path": "/alerts"},
}


def notebook(meta: JsonObject, *cells: str) -> bytes:
    sources: list[JsonValue] = [
        {"cell_type": "code", "source": c, "metadata": {}, "outputs": [], "execution_count": None}
        for c in cells
    ]
    return json.dumps(
        {"cells": sources, "metadata": {"knots": meta}, "nbformat": 4, "nbformat_minor": 5}
    ).encode()


def intake(source: str, *cells: str, version: int = 1, capability: str = "detection") -> KernelSpec:
    meta: JsonObject = {
        "kind": "bronze_intake",
        "capability": capability,
        "source": source,
        "outputs": [f"bronze.{source}"],
        "requests": INTAKE_REQUESTS,
    }
    return KernelSpec(
        notebook_id=f"{capability}/bronze-{source}",
        version=version,
        notebook=notebook(meta, *(cells or ("import knots\nknots.tick()\n",))),
        interval_seconds=5,
    )


def requests_kernel(
    source: str, *cells: str, version: int = 1, capability: str = "detection"
) -> KernelSpec:
    meta: JsonObject = {
        "kind": "bronze_requests",
        "capability": capability,
        "source": source,
        "outputs": [f"bronze.{source}"],
        "requests": INTAKE_REQUESTS,
        "queryKinds": ["alerts", "probe"],
    }
    default = "import knots\nq = knots.request()\nknots.answer([], [], truncated=False)\n"
    return KernelSpec(
        notebook_id=f"{capability}/bronze-{source}-requests",
        version=version,
        notebook=notebook(meta, *(cells or (default,))),
    )


def gold(capability: str, *cells: str, version: int = 1) -> KernelSpec:
    meta: JsonObject = {
        "kind": "gold",
        "capability": capability,
        "inputs": [{"dataset": "silver.cloud_sign_ins"}],
        "outputs": [f"gold.{capability}.alerts"],
    }
    return KernelSpec(
        notebook_id=f"{capability}/gold",
        version=version,
        notebook=notebook(meta, *(cells or ("import knots\nknots.tick()\n",))),
        interval_seconds=5,
    )


def sealed(index: int, request: str = "alerts") -> JsonObject:
    return {
        "id": f"00000000-0000-4000-8000-{index:012d}",
        "sha256": f"{index:064x}",
        "request": request,
        "data": {"severity": "high", "title": MARKER, "n": index},
        "record": {"occurredAt": f"2026-11-06T09:{index % 60:02d}:00+00:00"},
    }


class PagePort(TickPort):
    """A broker stand-in: ``count`` sealed items per fetch; records the calls."""

    def __init__(self, count: int = 3) -> None:
        self.count = count
        self.fetches: list[tuple[str, JsonObject]] = []
        self.advanced: list[str] = []
        self.emitted: list[tuple[str, JsonObject]] = []

    async def fetch(self, name: str, params: JsonObject) -> Fetched:
        self.fetches.append((name, params))
        return Fetched([sealed(i, name) for i in range(self.count)])

    async def advance(self, to: str) -> None:
        self.advanced.append(to)

    async def read(self, dataset: str, source: str | None) -> list[JsonObject]:
        return [{"userId": "user:ana.muster@privatbank.example", "n": i} for i in range(3)]

    async def emit_record(self, dataset: str, record: JsonObject, item: str | None) -> bool:
        self.emitted.append((dataset, record))
        return True

    def summary(self) -> JsonObject:
        return {"fetches": len(self.fetches)}


def fast_settings(**changes: object) -> KernelSettings:
    values: dict[str, object] = {
        "enabled": True,
        "poll_seconds": 0.2,
        "heartbeat_seconds": 0.5,
        "backoff_seconds": 0.1,
        "backoff_max_seconds": 0.4,
        "tick_timeout_seconds": 5.0,
        "start_timeout_seconds": 10.0,
        "stop_seconds": 2.0,
        **changes,
    }
    return KernelSettings.model_validate(values)


class Clock:
    """The host's clock, moved by the test (``monotonic`` plus an offset)."""

    def __init__(self) -> None:
        self._monotonic = time.monotonic
        self.offset = 0.0

    def __call__(self) -> float:
        return self._monotonic() + self.offset

    def advance(self, seconds: float) -> None:
        self.offset += seconds


class HostFactory(Protocol):
    def __call__(
        self,
        *specs: KernelSpec,
        catalog: StaticCatalog | None = None,
        settings: KernelSettings | None = None,
        ports: PortFactory = default_ports,
        leases: Leases | None = None,
        clock: Callable[[], float] | None = None,
    ) -> KernelHost: ...


@pytest.fixture
async def hosts() -> AsyncIterator[list[KernelHost]]:
    made: list[KernelHost] = []
    yield made
    for host in made:
        await host.aclose()


@pytest.fixture
def make_host(hosts: list[KernelHost]) -> HostFactory:
    def build(
        *specs: KernelSpec,
        catalog: StaticCatalog | None = None,
        settings: KernelSettings | None = None,
        ports: PortFactory = default_ports,
        leases: Leases | None = None,
        clock: Callable[[], float] | None = None,
    ) -> KernelHost:
        host = KernelHost(
            catalog=catalog or StaticCatalog(specs),
            leases=leases or LocalLeases(),
            settings=settings or fast_settings(),
            ports=ports,
            clock=clock or time.monotonic,
        )
        hosts.append(host)
        return host

    return build


def _server_url() -> str:
    return os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def database_url() -> Iterator[str]:
    server = _server_url()
    name = f"vibesoar_test_{secrets.token_hex(4)}"
    try:
        admin = psycopg.connect(_libpq(server), autocommit=True, connect_timeout=3)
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
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(name))
            )


def as_app_rw(engine: AsyncEngine) -> AsyncEngine:
    @event.listens_for(engine.sync_engine, "connect")
    def _set_role(dbapi_connection: DBAPIConnection, _record: object) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("SET ROLE app_rw")
        cursor.close()
        dbapi_connection.commit()

    return engine


@pytest.fixture
async def engines(database_url: str) -> AsyncIterator[list[AsyncEngine]]:
    """Engines as ``app_rw``; each test makes one per simulated worker process."""
    made: list[AsyncEngine] = []
    yield made
    for engine in made:
        await engine.dispose()


@pytest.fixture
def new_engine(database_url: str, engines: list[AsyncEngine]) -> Callable[[], AsyncEngine]:
    def build() -> AsyncEngine:
        engine = as_app_rw(async_engine(database_url))
        engines.append(engine)
        return engine

    return build


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    built = async_engine(database_url)
    yield async_sessionmaker(built, expire_on_commit=False)
    await built.dispose()


def system(engine: AsyncEngine) -> Sessions:
    return system_sessions(engine)
