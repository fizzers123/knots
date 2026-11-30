"""The Gold runtime's test world (NB-034): a throwaway database, real sandboxed kernels on
a kernel host with local leases, a test Gold notebook of Detection (``silver.signals`` to
``gold.detection.alerts``) and Silver written as a Silver notebook's runtime would.

The database tests skip without a reachable server unless VIBESOAR_REQUIRE_DB=1 (CI); the
kernel tests skip where the sandbox cannot run (not Linux x86-64, or Landlock below ABI 6).
All data is fictional: ``.example`` names, the marker never reaches a log or a summary.
"""

import json
import os
import platform
import secrets
import sys
from collections.abc import AsyncIterator, Iterator, Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import TYPE_CHECKING, Final

import psycopg
import pytest
from knots.notebook import sha256
from knots.sandbox import landlock_abi
from psycopg import sql
from pydantic import JsonValue
from sqlalchemy import delete, event, update
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from vibesoar_contracts.enums import Capability
from vibesoar_contracts.flows import (
    FlowEnvironment,
    FlowRunStatus,
    FlowStage,
    FlowVersionStatus,
    RunEnvironment,
)
from vibesoar_contracts.notebooks import NotebookKind
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings
from vibesoar_layers.datasets import RecordWrite, RecordWriter
from vibesoar_worker.capability_data.catalog import GoldNotebook
from vibesoar_worker.capability_data.notify import SilverChange, notify_silver_changed
from vibesoar_worker.kernels.settings import KernelSettings

if TYPE_CHECKING:
    from .support import Worlds

Sessions = async_sessionmaker[AsyncSession]
JsonObject = dict[str, JsonValue]
MARKER: Final = "ZH-MARKER-4711"
"""A value that must never reach a log line, a summary or an error code."""
SOURCE: Final = "sentinel"
T0: Final = datetime(2026, 11, 6, 9, 0, tzinfo=UTC)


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

PROJECT: Final = """import knots

for signal in knots.read("silver.signals"):
    title = signal["title"]
    if title == "FAIL":
        raise ValueError("a failing Gold notebook")
    if title == "CRASH":
        __import__("os")._exit(3)
    severity = "loud" if title == "BAD" else signal["severity"]
    knots.emit(
        "gold.detection.alerts",
        {
            "provider": "sentinel",
            "externalId": signal["externalId"],
            "via": "sentinel",
            "title": title,
            "severity": severity,
            "occurredAt": signal["observedAt"],
        },
    )
"""
"""The test Gold notebook: one alert per Silver signal. ``FAIL`` raises, ``CRASH`` ends
the kernel, ``BAD`` emits an alert that fails its contract."""


def notebook_bytes(meta: JsonObject, *cells: str) -> bytes:
    sources: list[JsonValue] = [
        {"cell_type": "code", "source": c, "metadata": {}, "outputs": [], "execution_count": None}
        for c in cells
    ]
    return json.dumps(
        {"cells": sources, "metadata": {"knots": meta}, "nbformat": 4, "nbformat_minor": 5}
    ).encode()


def gold_meta(
    every: int | None = None, *, read: str = "all", window: str | None = None
) -> JsonObject:
    source: JsonObject = {"dataset": "silver.signals", "read": read}
    if window is not None:
        source["window"] = window
    meta: JsonObject = {
        "kind": "gold",
        "capability": "detection",
        "inputs": [source],
        "outputs": ["gold.detection.alerts"],
    }
    if every is not None:
        meta["schedule"] = {"everySeconds": every}
    return meta


def gold_notebook(
    code: str = PROJECT,
    *,
    version: int = 1,
    every: int | None = None,
    read: str = "all",
    window: str | None = None,
) -> GoldNotebook:
    meta = gold_meta(every, read=read, window=window)
    return GoldNotebook.load("detection/gold", version, notebook_bytes(meta, code))


def signal(n: int, title: str = "Suspicious sign-in", severity: str = "high") -> JsonObject:
    return {
        "externalId": f"sig-{n}",
        "kind": "alert",
        "severity": severity,
        "title": title,
        "observedAt": (T0 + timedelta(seconds=n)).isoformat(),
    }


SILVER_WRITER: Final = RecordWriter.silver(
    source=SOURCE,
    notebook_id="detection/silver-sentinel",
    notebook_version=1,
    outputs=["silver.signals"],
)


async def write_silver(sessions: Sessions, records: Sequence[JsonObject]) -> None:
    """Write Silver signals and tell the Gold runtime, in one transaction (as the Silver
    notebooks' runtime would)."""
    prepared, refused = SILVER_WRITER.prepare_all(
        [
            RecordWrite(
                "silver.signals", r, observed_at=datetime.fromisoformat(str(r["observedAt"]))
            )
            for r in records
        ]
    )
    assert not refused
    async with sessions() as session, session.begin():
        await SILVER_WRITER.write(session, prepared)
        await notify_silver_changed(session, [SilverChange("signals", SOURCE)])


def fast_kernels(**changes: object) -> KernelSettings:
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
async def engine(database_url: str) -> AsyncIterator[AsyncEngine]:
    built = as_app_rw(async_engine(database_url))
    yield built
    await built.dispose()


@pytest.fixture
def sessions(engine: AsyncEngine, owner: Sessions) -> Sessions:
    """System scope as ``app_rw``: the worker's sessions (on empty record stores)."""
    del owner
    return system_sessions(engine)


@pytest.fixture
async def owner(database_url: str) -> AsyncIterator[Sessions]:
    """The migration login (no row level security). The record stores are emptied first:
    each test starts without Silver and Gold, nor a Gold commit mark (the flows and the
    append-only runs keep their rows; each test uses its own ids)."""
    built = async_engine(database_url)
    made = async_sessionmaker(built, expire_on_commit=False)
    async with made() as session, session.begin():
        await session.execute(delete(db.GoldRecord))
        await session.execute(delete(db.GoldCommitMark))
        await session.execute(delete(db.SilverRecord))
    yield made
    await built.dispose()


@pytest.fixture
async def worlds(engine: AsyncEngine, sessions: Sessions) -> AsyncIterator["Worlds"]:
    """Gold runtimes on kernel hosts, closed after the test (``support.Worlds``)."""
    from .support import Worlds

    made = Worlds(engine, sessions)
    yield made
    for world in made.made:
        await world.runtime.aclose()
        await world.host.aclose()


async def gold_records(owner: Sessions) -> dict[str, JsonObject]:
    """The stored Gold alerts by external id (as the owner: no row level security)."""
    from sqlalchemy import select

    async with owner() as session:
        rows = await session.execute(
            select(db.GoldRecord.record, db.GoldRecord.version).where(
                db.GoldRecord.capability == Capability.DETECTION
            )
        )
        found: dict[str, JsonObject] = {}
        for record, version in rows:
            stored: JsonObject = json.loads(json.dumps(record))
            stored["_version"] = version
            found[str(record["externalId"])] = stored
        return found


async def add_gold_version(
    owner: Sessions,
    data: bytes,
    *,
    version: int,
    status: FlowVersionStatus,
    commit: str | None = None,
) -> None:
    """``detection/gold`` at ``version`` as the life cycle would leave it (a sufficient
    test, deployed by ``admin1``, promoted by ``admin2``); once per test session, since the
    database lives for the session."""
    flow_id = "detection-gold"
    now = datetime(2026, 11, 6, 12, tzinfo=UTC)
    promoted = status is FlowVersionStatus.IN_PROD
    async with owner() as session, session.begin():
        for login in ("admin1", "admin2", "admin3"):
            await session.merge(db.User(id=login, display_name=login, roles=["platform_admin"]))
        if await session.get(db.Flow, flow_id) is None:
            session.add(
                db.Flow(
                    id=flow_id,
                    name="Detection Gold",
                    stage=FlowStage.CORRELATE,
                    repository_path="capabilities/detection/gold/gold.ipynb",
                    enabled=False,
                    capability_id=Capability.DETECTION,
                    notebook_kind=NotebookKind.GOLD,
                    notebook_stem="gold",
                )
            )
            await session.flush()
        if await session.get(db.FlowVersion, (flow_id, version)) is not None:
            return
        session.add(
            db.FlowVersion(
                flow_id=flow_id,
                version=version,
                commit_sha=commit or f"{version:040x}",
                branch="main",
                notebook_sha256=sha256(data),
                test_sha256="0" * 64,
                author_id="admin3",
                committed_at=now,
                test_passed=True,
                tests_run=3,
                tests_failed=0,
                coverage_percent=Decimal(100),
                test_ran_at=now,
                environment=FlowEnvironment.TEST,
                deployed_by="admin1",
                deployed_at=now,
                status=FlowVersionStatus.IN_TEST,
            )
        )
        if promoted:
            await session.flush()
            session.add(
                db.FlowRun(
                    flow_id=flow_id,
                    version=version,
                    environment=RunEnvironment.TEST,
                    started_at=now,
                    ended_at=now,
                    status=FlowRunStatus.SUCCEEDED,
                    input_count=1,
                    output_count=1,
                    rejected_count=0,
                )
            )
            await session.flush()
            await session.execute(
                update(db.FlowVersion)
                .where(db.FlowVersion.flow_id == flow_id, db.FlowVersion.version == version)
                .values(
                    status=FlowVersionStatus.IN_PROD,
                    environment=FlowEnvironment.PROD,
                    promoted_by="admin2",
                    promoted_at=now,
                )
            )
