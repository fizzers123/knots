"""CF-021: every request decides with one snapshot, and ``/readyz`` reports it."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import JsonValue
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.config_runtime import (
    ConfigRuntime,
    default_loader,
    get_runtime,
    install,
    sessions_for,
)
from vibesoar_api.config_runtime.core.content import NoContent
from vibesoar_api.config_runtime.core.context import activate
from vibesoar_api.config_runtime.core.loader import ConfigLoader
from vibesoar_api.config_runtime.core.settings import ConfigRuntimeSettings
from vibesoar_api.config_runtime.core.state import (
    UNAVAILABLE,
    Availability,
    LoadedVersion,
    Snapshot,
)
from vibesoar_api.health import router as health_router
from vibesoar_api.kernel.db import get_session
from vibesoar_api.kernel.events import current_policy_version
from vibesoar_api.kernel.principal import get_principal
from vibesoar_api.main import create_app
from vibesoar_contracts.config import ConfigProcessKind
from vibesoar_contracts.enums import Classification, Role, TicketType
from vibesoar_policy.active import active_policy
from vibesoar_policy.config.compiled import CompiledRbac
from vibesoar_policy.config.compiler import baseline_documents, compile_baseline, compile_rbac
from vibesoar_policy.engine import can
from vibesoar_policy.model import Action, Actor, Resource, ResourceKind
from vibesoar_policy.need_to_know import may_read

from .conftest import compiled_without_gp009

BASE = compile_baseline()
L1 = Actor(
    user_id="lmeier",
    roles=frozenset({Role.ANALYST_L1}),
    group_ids=frozenset({"soc-l1"}),
    max_classification=Classification.CONFIDENTIAL,
)
FW_REQUEST = Resource(
    kind=ResourceKind.TICKET,
    id="FW-REQ-31402",
    ticket_type=TicketType.FIREWALL_REQUEST,
    state="waiting_for_approval",
    assignment_group_id="network-security",
)


def _no_database() -> AbstractAsyncContextManager[AsyncSession]:
    raise ConnectionError("no database in this test")


class FixedLoader(ConfigLoader):
    """A loader whose snapshot the test sets (no database)."""

    def __init__(self, snapshot: Snapshot) -> None:
        super().__init__(
            sessions=_no_database,
            kind=ConfigProcessKind.API,
            settings=ConfigRuntimeSettings(),
            content=NoContent(),
            instance="api:fixed:1",
        )
        self.current = snapshot

    def snapshot(self) -> Snapshot:
        return self.current


def loaded(version: int, compiled: CompiledRbac) -> Snapshot:
    return Snapshot(
        Availability.READY,
        LoadedVersion(uuid4(), version, compiled.sha256(), compiled, None),
        None,
    )


def probe_app(loader: ConfigLoader | None) -> tuple[FastAPI, ConfigRuntime, asyncio.Event]:
    app = FastAPI()
    app.include_router(health_router)
    runtime = install(app, lambda _: None)
    runtime.loader = loader
    gate = asyncio.Event()
    first_read = asyncio.Event()

    @app.get("/probe/list")
    async def list_with_a_pause() -> dict[str, object]:
        """A list during which a promotion lands, at the gate."""
        before = can(L1, Action.TICKET_READ, FW_REQUEST).allowed
        first_read.set()
        await gate.wait()
        after = can(L1, Action.TICKET_READ, FW_REQUEST).allowed
        return {"before": before, "after": after, "version": current_policy_version()}

    @app.get("/probe/now")
    async def now() -> dict[str, object]:
        return {
            "read": can(L1, Action.TICKET_READ, FW_REQUEST).allowed,
            "version": current_policy_version(),
            "sameRules": active_policy() is not None,
        }

    app.state.first_read = first_read
    return app, runtime, gate


async def test_no_request_mixes_versions() -> None:
    loader = FixedLoader(loaded(1, BASE))
    app, _, gate = probe_app(loader)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        pending = asyncio.create_task(client.get("/probe/list"))
        await app.state.first_read.wait()
        promoted_without_gp009 = loaded(2, compiled_without_gp009())
        loader.current = promoted_without_gp009
        gate.set()
        during = (await pending).json()
        after = (await client.get("/probe/now")).json()
    assert during == {"before": True, "after": True, "version": "rbac:1"}
    assert after["read"] is False
    assert after["version"] == "rbac:2"


async def test_without_a_loadable_version_requests_are_refused_and_readyz_fails() -> None:
    app, _, _ = probe_app(FixedLoader(UNAVAILABLE))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        refused = await client.get("/probe/now")
        ready = await client.get("/readyz")
        alive = await client.get("/healthz")
    assert refused.status_code == 503
    assert refused.json()["details"] == {"reason": "config_unavailable"}
    assert ready.status_code == 503
    assert ready.json() == {"status": "unready", "checks": {"config": "config_unavailable"}}
    assert alive.status_code == 200


async def test_readyz_names_the_version_this_process_decides_with() -> None:
    app, _, _ = probe_app(FixedLoader(loaded(3, BASE)))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        ready = await client.get("/readyz")
    assert ready.status_code == 200
    assert ready.json() == {"status": "ok", "checks": {"config": "ok", "policyVersion": "rbac:3"}}


async def test_before_the_loader_starts_the_code_decides() -> None:
    app, _, _ = probe_app(None)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        body = (await client.get("/probe/now")).json()
    assert body["version"] == "code"
    assert body["read"] is True


def test_discovery_installs_the_runtime_once() -> None:
    app = create_app()
    runtime = get_runtime(app)
    assert runtime is not None
    assert install(app, default_loader) is runtime
    assert TestClient(app).get("/readyz").status_code == 200


def test_the_loader_reads_the_database_the_requests_read() -> None:
    plain = FastAPI()
    assert sessions_for(plain) is not None, "production: the kernel's engine"

    harness = FastAPI()
    harness.dependency_overrides[get_principal] = lambda: None
    assert sessions_for(harness) is None, "a test app without a database runs no loader"
    assert default_loader(harness) is None

    async def scratch() -> AsyncIterator[AsyncSession]:
        """A session dependency that is never opened here."""
        async with AsyncSession() as session:
            yield session

    with_db = FastAPI()
    with_db.dependency_overrides[get_session] = scratch
    assert sessions_for(with_db) is not None

    def odd() -> object:
        return None

    with_db.dependency_overrides[get_session] = odd
    assert sessions_for(with_db) is None


async def test_the_first_request_of_a_running_app_starts_the_loader() -> None:
    events: list[str] = []

    class Recording(FixedLoader):
        async def start(self) -> None:
            events.append("start")

        async def run(self, stop: asyncio.Event) -> None:
            await stop.wait()
            events.append("stopped")

    loader = Recording(loaded(1, BASE))
    app = FastAPI()
    app.include_router(health_router)
    runtime = install(app, lambda _: loader)
    async with app.router.lifespan_context(app):
        assert get_runtime(app) is runtime
        assert not runtime.resolved, "nothing is resolved before the first request"
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            ready = await client.get("/readyz")
            await client.get("/readyz")
        assert runtime.snapshot() is loader.current
        assert ready.json()["checks"]["policyVersion"] == "rbac:1"
    assert events == ["start", "stopped"], "started once, stopped with the app"


async def test_overrides_set_after_the_app_started_are_the_loaders_database() -> None:
    """A harness starts the app, then overrides ``get_session``: the loader reads the
    harness's database, never the one of the default settings."""
    seen: list[object] = []

    def factory(app: FastAPI) -> ConfigLoader | None:
        seen.append(sessions_for(app))
        return None

    async def scratch() -> AsyncIterator[AsyncSession]:
        """A session dependency that is never opened here."""
        async with AsyncSession() as session:
            yield session

    app = FastAPI()
    app.include_router(health_router)
    install(app, factory)
    async with app.router.lifespan_context(app):
        app.dependency_overrides[get_session] = scratch
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            await client.get("/healthz")
    assert len(seen) == 1
    assert seen[0] is not None

    harness = FastAPI()
    harness.include_router(health_router)
    created: list[ConfigLoader | None] = []

    def recording(a: FastAPI) -> ConfigLoader | None:
        created.append(default_loader(a))
        return None

    install(harness, recording)
    async with harness.router.lifespan_context(harness):
        harness.dependency_overrides[get_principal] = lambda: None
        transport = httpx.ASGITransport(app=harness)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            await client.get("/healthz")
    assert created == [None], "a harness without a database runs no loader"


async def test_without_a_lifespan_no_loader_runs() -> None:
    calls: list[str] = []

    def factory(_: FastAPI) -> ConfigLoader | None:
        calls.append("factory")
        return None

    app = FastAPI()
    app.include_router(health_router)
    install(app, factory)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        body = (await client.get("/readyz")).json()
    assert calls == []
    assert body["checks"]["policyVersion"] == "code"


@pytest.mark.parametrize("version", [1, 7])
def test_labels(version: int) -> None:
    assert loaded(version, BASE).label == f"rbac:{version}"


def test_a_request_reads_need_to_know_with_the_teams_of_the_loaded_version() -> None:
    """C14 (CF-040): `needToKnow.hr.grantedToTeams: [insider-risk]` reaches the entity
    masking through the request's snapshot, and only there."""
    documents = dict(baseline_documents())
    documents["attributes"] = documents["attributes"].replace(
        b"    grantedToTeams: [] #", b"    grantedToTeams: [insider-risk] #", 1
    )
    c14 = compile_rbac(documents)
    lead = Actor(
        user_id="pfrei",
        roles=frozenset({Role.ANALYST_L2}),
        group_ids=frozenset({"insider-risk", "soc-l2"}),
        max_classification=Classification.CONFIDENTIAL,
    )
    envelope: dict[str, JsonValue] = {
        "restricted": True,
        "classification": "confidential",
        "needToKnow": "hr",
    }
    snapshot = Snapshot(Availability.READY, LoadedVersion(uuid4(), 2, c14.sha256(), c14, None))
    assert not may_read(lead, envelope)
    with activate(snapshot):
        assert may_read(lead, envelope)
    assert not may_read(lead, envelope)
