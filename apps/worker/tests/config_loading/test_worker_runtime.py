"""CF-021 in the worker: the same loader, one snapshot per job, ``policyVersion`` on every
event a job writes, and ``/readyz`` that fails without a loadable version."""

import asyncio
from contextlib import AbstractAsyncContextManager
from pathlib import Path
from typing import cast
from uuid import uuid4

import pytest
from procrastinate.job_context import JobContext
from procrastinate.worker import Worker
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from vibesoar_contracts.config import (
    AUDIT_LOADED,
    POLICY_VERSION_KEY,
    ConfigLoadStatus,
    ConfigProcessKind,
)
from vibesoar_db.models import OutboxEvent
from vibesoar_policy.active import active_policy
from vibesoar_policy.config.compiler import compile_baseline
from vibesoar_worker.config import ConfigUnavailableError, WorkerConfigRuntime
from vibesoar_worker.config.core.content import NoContent
from vibesoar_worker.config.core.context import activate, current_snapshot
from vibesoar_worker.config.core.loader import ConfigLoader
from vibesoar_worker.config.core.settings import ConfigRuntimeSettings
from vibesoar_worker.config.core.state import UNAVAILABLE, Availability, LoadedVersion, Snapshot
from vibesoar_worker.config.stamp import stamp_policy_version
from vibesoar_worker.health import HealthState, serve_health

from .conftest import World

BASE = compile_baseline()
ROOT = Path(__file__).resolve().parents[4]
API_CORE = ROOT / "apps/api/src/vibesoar_api/config_runtime/core"
WORKER_CORE = ROOT / "apps/worker/src/vibesoar_worker/config/core"
JOB = cast(JobContext, object())
WORKER = cast(Worker, object())
LOADED = Snapshot(
    Availability.READY,
    LoadedVersion(uuid4(), 4, BASE.sha256(), BASE, None),
    None,
)


def _no_database() -> AbstractAsyncContextManager[AsyncSession]:
    raise ConnectionError("no database in this test")


class FixedLoader(ConfigLoader):
    def __init__(self, snapshot: Snapshot) -> None:
        super().__init__(
            sessions=_no_database,
            kind=ConfigProcessKind.WORKER,
            settings=ConfigRuntimeSettings(),
            content=NoContent(),
            instance="worker:fixed:1",
        )
        self.current = snapshot

    def snapshot(self) -> Snapshot:
        return self.current


def test_the_worker_core_is_the_api_core_byte_for_byte() -> None:
    api = {p.name: p.read_bytes() for p in API_CORE.glob("*.py")}
    worker = {p.name: p.read_bytes() for p in WORKER_CORE.glob("*.py")}
    assert api, "the API core exists"
    assert worker == api, "copy apps/api/.../config_runtime/core to the worker unchanged"


async def test_a_job_runs_under_one_snapshot() -> None:
    runtime = WorkerConfigRuntime(FixedLoader(LOADED))
    seen: list[object] = []

    async def job() -> object:
        seen.append(current_snapshot())
        seen.append(active_policy() is BASE.policy)
        return "done"

    assert await runtime.middleware(job, JOB, WORKER) == "done"
    assert seen == [LOADED, True]
    assert current_snapshot() is None, "nothing leaks out of the job"


async def test_without_a_loadable_version_no_job_runs() -> None:
    runtime = WorkerConfigRuntime(FixedLoader(UNAVAILABLE))
    ran: list[bool] = []

    async def job() -> object:
        ran.append(True)
        return None

    with pytest.raises(ConfigUnavailableError):
        await runtime.middleware(job, JOB, WORKER)
    assert ran == []
    assert not runtime.ready()


def test_every_event_of_a_job_carries_its_policy_version() -> None:
    session = Session()
    event = OutboxEvent(
        event_type="ticket.created",
        aggregate_type="ticket",
        aggregate_id="SEC-INC-48213",
        actor_id="vibesoar",
        payload={POLICY_VERSION_KEY: "forged"},
    )
    session.add(event)
    stamp_policy_version(session)
    assert event.payload[POLICY_VERSION_KEY] == "forged", "outside a job nothing changes"
    with activate(LOADED):
        stamp_policy_version(session)
    assert event.payload[POLICY_VERSION_KEY] == "rbac:4"
    session.expunge_all()


async def _get(port: int, path: str) -> str:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    await writer.drain()
    data = await reader.read()
    writer.close()
    return data.decode()


async def test_readyz_fails_without_a_loadable_version() -> None:
    loader = FixedLoader(UNAVAILABLE)
    state = HealthState(ready=True, config=WorkerConfigRuntime(loader).ready)
    server = await serve_health(state, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        refused = await _get(port, "/readyz")
        loader.current = LOADED
        ready = await _get(port, "/readyz")
    assert " 503 " in refused.splitlines()[0]
    assert refused.endswith('{"status":"config_unavailable"}')
    assert " 200 " in ready.splitlines()[0]


async def test_the_worker_loader_loads_and_reports_as_a_worker(world: World) -> None:
    v1 = world.baseline(BASE)
    loader = ConfigLoader(
        sessions=world.sessions(),
        kind=ConfigProcessKind.WORKER,
        settings=ConfigRuntimeSettings(),
        content=NoContent(),
        instance="worker:test:1",
    )
    runtime = WorkerConfigRuntime(loader)
    await runtime.start()
    assert runtime.ready()
    assert loader.snapshot().label == "rbac:1"
    (load,) = world.loads()
    assert (load.process_kind, load.status, load.version_id) == (
        ConfigProcessKind.WORKER,
        ConfigLoadStatus.LOADED,
        v1.id,
    )
    (event,) = world.events(AUDIT_LOADED)
    assert event.payload["processKind"] == "worker"
    stop = asyncio.Event()
    stop.set()
    await runtime.run(stop)
