"""NB-022 on a throwaway database, as ``app_rw`` under row level security: the API's kernel
calls (``vibesoar_layers.calls``) answered by a test-side ``CallServer`` holding the lease,
by the worker's real kernel host with a sandboxed requests notebook, and not answered at
all; the API's transactions are never in system scope; the PROD requests notebooks of
``connector_versions`` decide which sources are asked through a kernel (NB-015).

The server comes from VIBESOAR_TEST_DATABASE_URL, else VIBESOAR_DATABASE_URL. Without a
reachable server the tests skip, unless VIBESOAR_REQUIRE_DB=1 (CI).
"""

import asyncio
import json
import os
import platform
import sys
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from pathlib import Path
from secrets import token_hex
from typing import Final

import psycopg
import pytest
import structlog
from sqlalchemy import Engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import Session

from vibesoar_api.connector_runtime.kernel_bridge import (
    CALL_CLASSIFICATION,
    BridgeSettings,
    DatabaseRequestsCatalog,
    KernelBridgeConnector,
    KernelClient,
    KernelUnavailableError,
    Route,
    RouteRefused,
    call_scope,
    tick_params,
)
from vibesoar_connector_sdk import QueryResult
from vibesoar_connector_sdk.content.capability import read_capability_directory
from vibesoar_connector_sdk.kinds import QUERY_KINDS
from vibesoar_contracts.base import JsonValue
from vibesoar_contracts.connector_content import ConnectorVersionOrigin, ConnectorVersionStatus
from vibesoar_db import models as db
from vibesoar_db.engine import async_engine, sync_engine
from vibesoar_db.migrate import upgrade
from vibesoar_db.rls import system_sessions
from vibesoar_db.settings import DbSettings
from vibesoar_layers.calls import (
    ANSWERS_CHANNEL,
    CALLS_CHANNEL,
    Answer,
    CallServer,
    Delivery,
    Notifications,
    PendingCall,
    listen_connect,
)
from vibesoar_worker.kernels.tick import TickAnswer, TickOutcome, TickStatus

from .notebook_folders import write_capabilities
from .test_kernel_bridge import DEVICE, MARKER, Definition

EDR: Final = "defender-endpoint"
KERNEL: Final = f"requests:{EDR}"
HOLDER: Final = "worker:knots-worker-1:7"
NOTEBOOK: Final = "detection/bronze-defender-endpoint-requests"
PARAMS: Final[dict[str, JsonValue]] = {"deviceId": "device:laptop-zh-0412"}

Sessions = async_sessionmaker[AsyncSession]


def _libpq(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture(scope="module")
def database_url() -> Iterator[str]:
    server = os.environ.get("VIBESOAR_TEST_DATABASE_URL") or (
        DbSettings().database_url.get_secret_value()
    )
    name = f"vibesoar_test_nb022_{token_hex(4)}"
    try:
        admin = psycopg.connect(_libpq(server), autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as error:
        if os.environ.get("VIBESOAR_REQUIRE_DB") == "1":
            raise
        pytest.skip(f"PostgreSQL not reachable ({error.__class__.__name__}); run `make db-up`")
    with admin:
        admin.execute(psycopg.sql.SQL("CREATE DATABASE {}").format(psycopg.sql.Identifier(name)))
    url = make_url(server).set(database=name).render_as_string(hide_password=False)
    try:
        upgrade(url)
        yield url
    finally:
        with psycopg.connect(_libpq(server), autocommit=True) as admin:
            admin.execute(
                psycopg.sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                    psycopg.sql.Identifier(name)
                )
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
def api(engine: AsyncEngine) -> Sessions:
    """The API's sessions: ``app_rw`` with no scope of their own (``call_scope`` scopes)."""
    return async_sessionmaker(engine, expire_on_commit=False)


@pytest.fixture
def system(engine: AsyncEngine) -> Sessions:
    """The worker's: system scope."""
    return system_sessions(engine)


@pytest.fixture(scope="module")
def owner(database_url: str) -> Iterator[Engine]:
    built = sync_engine(database_url)
    yield built
    built.dispose()


@pytest.fixture
async def listeners(engine: AsyncEngine) -> AsyncIterator[tuple[Notifications, Notifications]]:
    connect = listen_connect(engine)
    async with (
        Notifications(connect, CALLS_CHANNEL) as calls,
        Notifications(connect, ANSWERS_CHANNEL) as answers,
    ):
        assert await calls.wait_connected(5)
        assert await answers.wait_connected(5)
        yield calls, answers


async def hold(system: Sessions, kernel_id: str = KERNEL, holder: str = HOLDER) -> None:
    async with system() as session, session.begin():
        await session.execute(
            text("DELETE FROM kernel_leases WHERE kernel_id = :k"), {"k": kernel_id}
        )
        await session.execute(
            text("INSERT INTO kernel_leases (kernel_id, holder) VALUES (:k, :h)"),
            {"k": kernel_id, "h": holder},
        )


async def release(system: Sessions, kernel_id: str = KERNEL) -> None:
    async with system() as session, session.begin():
        await session.execute(
            text("DELETE FROM kernel_leases WHERE kernel_id = :k"), {"k": kernel_id}
        )


def call_row(owner: Engine, call_id: uuid.UUID) -> tuple[str, str, str]:
    with owner.connect() as connection:
        found = connection.execute(
            text("SELECT status, classification, submitted_by FROM kernel_calls WHERE id = :id"),
            {"id": call_id},
        ).one()
    return str(found[0]), str(found[1]), str(found[2])


def calls_count(owner: Engine) -> int:
    with owner.connect() as connection:
        return int(connection.execute(text("SELECT count(*) FROM kernel_calls")).scalar_one())


ROUTE: Final = Route(EDR, NOTEBOOK, 1, {"device": QUERY_KINDS["endpoint.device"]})


class Fixed:
    def __init__(self, route: Route | RouteRefused | None) -> None:
        self.value = route

    async def route(self, source_id: str) -> Route | RouteRefused | None:
        return self.value if source_id == EDR else None


def bridge(client: KernelClient, seconds: float = 3.0) -> KernelBridgeConnector:
    return KernelBridgeConnector(
        Definition(EDR),
        source_id=EDR,
        catalog=Fixed(ROUTE),
        client=lambda: client,
        settings=BridgeSettings(call_seconds=seconds),
    )


class Serving:
    def __init__(
        self, server: CallServer, handler: Callable[[PendingCall], Awaitable[Answer]]
    ) -> None:
        self.stop = asyncio.Event()
        self.task = asyncio.create_task(server.serve(KERNEL, handler, stop=self.stop))

    async def close(self) -> None:
        self.stop.set()
        await asyncio.wait_for(self.task, 5)


@pytest.mark.serial
async def test_a_query_is_answered_through_the_queue_in_the_hosts_wire_format(
    api: Sessions,
    system: Sessions,
    owner: Engine,
    listeners: tuple[Notifications, Notifications],
) -> None:
    calls, answers = listeners
    await hold(system)
    seen: list[PendingCall] = []

    async def handler(call: PendingCall) -> Answer:
        seen.append(call)
        outcome = TickOutcome(
            KERNEL,
            TickStatus.DONE,
            number=1,
            answer=TickAnswer(records=[DEVICE], refs=("sha-item-1",), truncated=False),
            fetched=("sha-item-1",),
        )
        return Answer(answer={"tick": outcome.to_json()}, refs=["sha-item-1"])

    server = CallServer(system, holder=HOLDER, calls=calls, poll_seconds=30)
    serving = Serving(server, handler)
    client = KernelClient(api, process="api:knots-api-1:3", answers=lambda: answers)
    connector = bridge(client)
    try:
        with structlog.testing.capture_logs() as logs:
            began = time.monotonic()
            answer = await connector.query_answered("device", PARAMS)
            elapsed = time.monotonic() - began
    finally:
        await serving.close()
        await release(system)
    assert answer.result == QueryResult(kind="device", items=[DEVICE])
    assert answer.refs == ("sha-item-1",)
    assert elapsed < 1, "the notifications carry it (the server polls every 30 s)"
    assert [(c.operation, c.params, c.classification) for c in seen] == [
        ("tick", tick_params("device", PARAMS), CALL_CLASSIFICATION)
    ]
    assert call_row(owner, answer.call_id) == ("answered", "confidential", "api:knots-api-1:3")
    assert MARKER not in repr(logs)
    assert "laptop-zh-0412" not in repr(logs)


async def test_no_live_holder_fails_at_once_without_a_call(
    api: Sessions, system: Sessions, owner: Engine
) -> None:
    await release(system)
    before = calls_count(owner)
    connector = bridge(KernelClient(api, process="api:knots-api-1:3"), seconds=5)
    began = time.monotonic()
    with pytest.raises(KernelUnavailableError, match=r"connector_unavailable \(kernel_unavailable"):
        await connector.query("device", PARAMS)
    assert time.monotonic() - began < 1
    assert calls_count(owner) == before


@pytest.mark.serial
async def test_a_call_nobody_answers_expires_and_is_never_delivered_late(
    api: Sessions, system: Sessions, owner: Engine
) -> None:
    """A holder whose kernel never answers (a hung host): the call ends at its deadline,
    and an answer written after it is refused by the database."""
    await hold(system)
    client = KernelClient(api, process="api:knots-api-1:3")
    connector = bridge(client, seconds=1.0)
    began = time.monotonic()
    try:
        with pytest.raises(KernelUnavailableError, match="kernel_unavailable"):
            await connector.query("device", PARAMS)
        elapsed = time.monotonic() - began
        assert 0.9 < elapsed < 3
        server = CallServer(system, holder=HOLDER)
        async with system() as session, session.begin():
            pending = (
                await session.execute(
                    text("SELECT id FROM kernel_calls WHERE kernel_id = :k AND status = 'pending'"),
                    {"k": KERNEL},
                )
            ).scalars()
            ids = list(pending)
        assert len(ids) == 1, "pending in the API's scope; the host's sweep expires it"
        late = PendingCall(
            id=ids[0],
            kernel_id=KERNEL,
            operation="tick",
            params={},
            classification=CALL_CLASSIFICATION,
            submitted_by="api:knots-api-1:3",
            deadline=0.0,
        )
        assert await server.answer(late, Answer(answer={"tick": {}})) is Delivery.LATE
        assert call_row(owner, ids[0])[0] == "expired"
    finally:
        await release(system)


async def test_the_api_calls_in_a_scope_of_their_own_never_system_scope(
    api: Sessions, system: Sessions
) -> None:
    """The call scope may insert a call and read back that call only."""
    other = uuid.uuid4()
    async with system() as session, session.begin():
        await session.execute(
            text(
                "INSERT INTO kernel_calls (id, kernel_id, operation, params, params_sha256, "
                "classification, submitted_by, deadline_at) VALUES (:id, :k, 'tick', '{}', "
                ":sha, 'internal', 'worker:w:1', now() + interval '1 minute')"
            ),
            {"id": other, "k": KERNEL, "sha": "0" * 64},
        )
    scope = call_scope()
    async with api() as session, session.begin():
        await scope(session)
        system_on = (await session.execute(text("SELECT vibesoar_system_scope()"))).scalar_one()
        visible = (await session.execute(text("SELECT count(*) FROM kernel_calls"))).scalar_one()
        clearance = (
            await session.execute(text("SELECT current_setting('vibesoar.max_classification')"))
        ).scalar_one()
    assert system_on is False
    assert visible == 0, "another call is never visible to the API's transaction"
    assert clearance == CALL_CLASSIFICATION.value


def sandbox_available() -> bool:
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "AMD64"):
        return False
    try:
        from knots.sandbox import landlock_abi

        return landlock_abi() >= 6
    except OSError:
        return False


needs_sandbox = pytest.mark.skipif(
    not sandbox_available(), reason="long-lived kernels need Linux x86-64 with Landlock ABI 6"
)


@needs_sandbox
async def test_the_workers_kernel_host_answers_the_apis_query(
    database_url: str, api: Sessions, owner: Engine, tmp_path: Path
) -> None:
    """End to end: the generated requests notebook of ``defender-endpoint`` (NB-011's
    split of ``connectors/``) in a real sandboxed kernel of the worker's host, which holds
    the lease; the API's bridge asks it through ``kernel_calls`` and gets the device."""
    from vibesoar_worker.kernels.runtime import build_host
    from vibesoar_worker.kernels.settings import KernelSettings
    from vibesoar_worker.kernels.spec import KernelSpec, StaticCatalog
    from vibesoar_worker.kernels.tick import Fetched, JsonObject, TickPort, TickRequest

    root = write_capabilities(tmp_path / "capabilities", [EDR])
    folder = read_capability_directory(root / "detection")
    stem = "bronze-defender-endpoint-requests"
    spec = KernelSpec(notebook_id=NOTEBOOK, version=1, notebook=folder.notebook(stem))
    fetched: list[tuple[str, JsonObject]] = []

    class Port(TickPort):
        async def fetch(self, name: str, params: JsonObject) -> Fetched:
            fetched.append((name, params))
            item: JsonObject = {
                "id": "00000000-0000-4000-8000-000000000412",
                "sha256": "4" * 64,
                "request": name,
                "data": dict(DEVICE),
                "record": None,
            }
            return Fetched([item])

    def ports(_spec: KernelSpec, _request: TickRequest) -> TickPort:
        return Port()

    settings = KernelSettings.model_validate(
        {
            "enabled": True,
            "poll_seconds": 0.2,
            "heartbeat_seconds": 0.5,
            "tick_timeout_seconds": 5.0,
            "start_timeout_seconds": 10.0,
            "stop_seconds": 2.0,
        }
    )
    worker_engine = as_app_rw(async_engine(database_url))
    host = await build_host(worker_engine, StaticCatalog([spec]), ports=ports, settings=settings)
    assert host is not None
    api_engine = as_app_rw(async_engine(database_url))
    connect = listen_connect(api_engine)
    client = KernelClient(
        async_sessionmaker(api_engine, expire_on_commit=False),
        process="api:knots-api-1:3",
        answers=lambda: Notifications(connect, ANSWERS_CHANNEL),
    )
    try:
        lease_within_10_s = range(100)
        for _ in lease_within_10_s:
            if KERNEL in host.host.held():
                break
            await asyncio.sleep(0.1)
        assert KERNEL in host.host.held()
        connector = bridge(client, seconds=8)
        answer = await connector.query_answered("device", PARAMS)
        assert answer.result.items == [DEVICE]
        assert answer.refs == ("00000000-0000-4000-8000-000000000412",)
        assert fetched == [("query", {})]
        assert call_row(owner, answer.call_id)[0] == "answered"
    finally:
        await client.aclose()
        await host.aclose()
        await worker_engine.dispose()
        await api_engine.dispose()


def store_notebook(
    owner: Engine,
    root: Path,
    capability: str,
    source_id: str,
    *,
    version: int,
    status: ConnectorVersionStatus,
    tamper: bool = False,
) -> None:
    """The source's requests notebook as NB-015 keeps it: ``<capability>--<stem>``. The
    baseline starts in PROD."""
    from vibesoar_api.notebooks.content import NAMESPACES

    stem = f"bronze-{source_id}-requests"
    folder = read_capability_directory(root / capability)
    compiled = folder.compile(namespaces=NAMESPACES).notebooks[stem]
    assert compiled.compilation is not None
    value = json.loads(compiled.compilation.canonical_json)
    if tamper:
        value["product"] = "Tampered"
    with Session(owner, expire_on_commit=False) as s:
        now = s.execute(text("SELECT now()")).scalar_one()
        s.add(
            db.ConnectorVersion(
                id=uuid.uuid4(),
                connector_id=f"{capability}--{stem}",
                version=version,
                origin=ConnectorVersionOrigin.BASELINE,
                commit_sha=None,
                content_sha256=compiled.notebook.sha256,
                compiled=value,
                compiled_sha256=compiled.compilation.sha256,
                script_hashes=[],
                schema_version=1,
                reads_changed=False,
                actions_changed=False,
                owner_approval_required=False,
                status=ConnectorVersionStatus.IN_PROD,
                author_id="knots",
                contributor_ids=[],
                committed_at=now,
                synced_at=now,
            )
        )
        s.commit()
    if status is not ConnectorVersionStatus.IN_PROD:
        set_status(owner, f"{capability}--{stem}", status)


def set_status(owner: Engine, connector_id: str, status: ConnectorVersionStatus) -> None:
    with owner.begin() as connection:
        connection.execute(
            text(
                "UPDATE connector_versions SET status = CAST(:status AS text), "
                "degraded_at = CASE WHEN CAST(:status AS text) = 'degraded' THEN now() "
                "ELSE degraded_at END WHERE connector_id = :id"
            ),
            {"status": status.value, "id": connector_id},
        )


def retire_all(owner: Engine) -> None:
    with owner.begin() as connection:
        connection.execute(
            text(
                "UPDATE connector_versions SET status = 'retired' "
                "WHERE connector_id LIKE '%--%' AND status <> 'retired'"
            )
        )


async def test_the_prod_requests_notebooks_decide_the_route(
    api: Sessions, owner: Engine, tmp_path: Path
) -> None:
    root = write_capabilities(tmp_path / "capabilities", [EDR, "fortigate", "citrix", "tenable"])
    retire_all(owner)
    store_notebook(owner, root, "detection", EDR, version=2, status=ConnectorVersionStatus.IN_PROD)
    store_notebook(
        owner,
        root,
        "firewall_policy",
        "fortigate",
        version=3,
        status=ConnectorVersionStatus.DEGRADED,
    )
    store_notebook(
        owner, root, "identity", "citrix", version=2, status=ConnectorVersionStatus.RETIRED
    )
    store_notebook(
        owner,
        root,
        "detection",
        "tenable",
        version=2,
        status=ConnectorVersionStatus.IN_PROD,
        tamper=True,
    )
    try:
        catalog = DatabaseRequestsCatalog(api, BridgeSettings(catalog_seconds=0.1))
        routes = await catalog.routes()
        edr = routes[EDR]
        assert isinstance(edr, Route)
        assert (edr.notebook_id, edr.version, edr.kernel_id) == (NOTEBOOK, 2, KERNEL)
        assert sorted(edr.kinds) == [
            "alerts",
            "device",
            "device_timeline",
            "indicators",
            "machine_actions",
        ]
        firewall = routes["fortigate"]
        assert isinstance(firewall, Route), "a degraded version still runs in PROD"
        assert firewall.version == 3
        assert "citrix" not in routes, "a retired version is not in PROD: the definition answers"
        assert routes["tenable"] == RouteRefused("tenable"), "a value that does not verify"
    finally:
        retire_all(owner)
    await asyncio.sleep(0.15)
    assert await catalog.routes() == {}, "a stopped or rolled back notebook leaves the route"
