"""BD-012: the notebook life-cycle routes the capability pages refetch after are committed
before the answer leaves, as the source stop and resume (BD-011).

The pages (``apps/web/src/capabilities/api.ts``) invalidate the notebook, the flows and the
connector definitions after a sync, a deploy, an owner approval, a promotion, a degraded
mark and a rollback, and the switch state after an equivalence run or a switch (FT-002);
the refetch must find the change. Each test drives a fresh copy of the database to the
step before the route, then reads the change on a second connection while the route's
answer is being sent (``committing.post_and_read``).
"""

from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.connector_content import routes as connector_routes
from vibesoar_api.connector_content.activation import ensure_baseline
from vibesoar_api.connector_content.settings import (
    ConnectorContentSettings,
    get_connector_settings,
)
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel import db as kernel_db
from vibesoar_api.kernel.errors import install_error_handlers
from vibesoar_api.kernel.principal import get_principal
from vibesoar_api.notebooks import routes as notebook_routes
from vibesoar_api.notebooks.settings import NotebookSettings, get_notebook_settings
from vibesoar_api.tickets.deps import get_now
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.enums import Capability
from vibesoar_contracts.notebooks import AUDIT_EQUIVALENCE_REQUESTED
from vibesoar_db import models as db
from vibesoar_db.settings import sqlalchemy_url

from .committing import Read, autocommit_session, cloned_database, post_and_read, value_at
from .conftest import JUSTIFICATION, NOW, Caller, Repo, scratch_database, seed
from .content import ALERTS_V2, DET, GOLD, INTAKE, ISOLATE, intake, notebook
from .helpers import (
    complete_shadow,
    detail,
    equivalence_passed,
    flow_to_prod,
    nb,
    pass_tests,
    promote_body,
    registered,
    sync,
    to_prod,
    to_test,
)

CAPABILITY = "detection"


@pytest.fixture(scope="module")
def template_url() -> Iterator[str]:
    yield from scratch_database("bd012nb")


@pytest.fixture(scope="module")
def seeded() -> list[bool]:
    return []


@pytest.fixture
async def engine(
    template_url: str,
    seeded: list[bool],
    connector_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncIterator[AsyncEngine]:
    """The production session dependency on a fresh copy of the seeded world: the people
    and Defender XDR and Defender for Endpoint v1 in PROD (the ``legacy`` world)."""

    async def world(s: AsyncSession) -> None:
        await seed(s)
        await ensure_baseline(s, NOW - timedelta(days=30), connector_dir)

    async with cloned_database(template_url, seeded, world) as url:
        created = create_async_engine(sqlalchemy_url(url), poolclass=NullPool)
        monkeypatch.setattr(kernel_db, "_engine", created)
        try:
            yield created
        finally:
            await created.dispose()


@pytest.fixture
def routes_only(
    engine: AsyncEngine,
    caller: Caller,
    repo: Repo,
    canaries: Path,
    baseline_dir: Path,
    content_settings: ConnectorContentSettings,
) -> FastAPI:
    application = FastAPI()
    install_error_handlers(application)
    application.include_router(notebook_routes.router)
    application.include_router(connector_routes.router)
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(
        repository=repo.path, canary_definitions=canaries
    )
    application.dependency_overrides[get_connector_settings] = lambda: content_settings
    application.dependency_overrides[get_notebook_settings] = lambda: NotebookSettings(
        baseline_dir=baseline_dir
    )
    return application


@pytest.fixture
async def client(routes_only: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """The steps before the route: each request is committed when it returns."""
    transport = httpx.ASGITransport(app=routes_only)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


@pytest.fixture
async def worker(engine: AsyncEngine) -> AsyncIterator[AsyncSession]:
    """The worker's results, committed at once."""
    async with autocommit_session(engine) as s:
        yield s


def _chain(stem: str) -> str:
    return f"{CAPABILITY}--{stem}"


def status_of(engine: AsyncEngine, stem: str, number: int) -> Read:
    """Read on a new connection each time (the engine has no pool), as the next request."""

    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(db.ConnectorVersion.status).where(
                    db.ConnectorVersion.connector_id == _chain(stem),
                    db.ConnectorVersion.version == number,
                )
            )
            return None if found is None else found.value

    return read


def latest_of(engine: AsyncEngine, stem: str) -> Read:
    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(func.max(db.ConnectorVersion.version)).where(
                    db.ConnectorVersion.connector_id == _chain(stem)
                )
            )
            return None if found is None else str(found)

    return read


def latest_approval(engine: AsyncEngine) -> Read:
    """The newest decided approval: each test starts on a world without any."""

    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(db.Approval.id)
                .where(db.Approval.decided_at.is_not(None))
                .order_by(db.Approval.decided_at.desc())
                .limit(1)
            )
            return None if found is None else str(found)

    return read


def _intake_change(repo: Repo) -> None:
    """A narrower intake query: the next version of the intake notebook."""
    meta = intake()
    alerts = dict(ALERTS_V2)
    alerts["query"] = {
        "since": "{{ cursor.since | iso8601 }}",
        "top": "{{ page.size }}",
        "$filter": "x eq 1",
    }
    requests = meta["requests"]
    assert isinstance(requests, dict)
    requests["alerts_v2"] = alerts
    repo.write(f"{DET}/{file_of(INTAKE)}", notebook(meta))
    repo.commit("narrower intake")


async def test_the_sync_is_read_back_at_once(
    routes_only: FastAPI, engine: AsyncEngine, caller: Caller
) -> None:
    caller.use("admin1")
    status, answer, seen = await post_and_read(
        routes_only, "/notebooks/sync", {}, latest_of(engine, INTAKE)
    )
    assert status == 200, answer
    refs = value_at(answer, "registered")
    assert isinstance(refs, list), answer
    numbers = [
        r["version"]
        for r in refs
        if isinstance(r, dict) and r["notebookId"] == f"{CAPABILITY}/{INTAKE}"
    ]
    assert numbers, answer
    assert seen == str(numbers[-1])


async def test_the_deploy_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
) -> None:
    caller.use("admin1")
    [number] = registered(await sync(client), INTAKE)
    await pass_tests(worker, INTAKE, number, caller.now)
    current = await detail(client, INTAKE, number)
    body = {
        "commitSha": current["commitSha"],
        "notebookSha256": current["notebookSha256"],
        "note": "change",
        "justification": JUSTIFICATION,
    }
    status, answer, seen = await post_and_read(
        routes_only,
        f"{nb(INTAKE)}/versions/{number}/deploy-test",
        body,
        status_of(engine, INTAKE, number),
    )
    assert (status, value_at(answer, "status")) == (200, "in_test"), answer
    assert seen == "in_test"


async def test_the_owner_approval_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
) -> None:
    number = await to_test(client, worker, caller, ISOLATE)
    current = await detail(client, ISOLATE, number)
    caller.use("sbrunner")
    body = {
        "notebookSha256": current["notebookSha256"],
        "requestsSha256": current["requestsSha256"],
        "codeSha256": current["codeSha256"],
        "justification": "The CISO office agrees with the action change, CHG-60015.",
        "note": "approved",
    }
    status, answer, seen = await post_and_read(
        routes_only, f"{nb(ISOLATE)}/versions/{number}/approve-owner", body, latest_approval(engine)
    )
    assert status == 200, answer
    assert seen == value_at(answer, "id")


async def test_the_promotion_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
) -> None:
    number = await to_test(client, worker, caller, INTAKE)
    shadow = await complete_shadow(worker, INTAKE, number, caller.now)
    current = await detail(client, INTAKE, number)
    caller.use("admin2")
    status, answer, seen = await post_and_read(
        routes_only,
        f"{nb(INTAKE)}/versions/{number}/promote-prod",
        promote_body(current, shadow),
        status_of(engine, INTAKE, number),
    )
    assert (status, value_at(answer, "status")) == (200, "in_prod"), answer
    assert seen == "in_prod"


async def test_the_degraded_mark_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
) -> None:
    number = await to_prod(client, worker, caller, INTAKE)
    caller.use("pfrei")
    status, answer, seen = await post_and_read(
        routes_only,
        f"{nb(INTAKE)}/versions/{number}/mark-degraded",
        {"reason": "canary failed"},
        status_of(engine, INTAKE, number),
    )
    assert (status, value_at(answer, "status")) == (200, "degraded"), answer
    assert seen == "degraded"


async def test_the_rollback_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    repo: Repo,
) -> None:
    first = await to_prod(client, worker, caller, INTAKE)
    _intake_change(repo)
    caller.use("admin1")
    [second] = registered(await sync(client), INTAKE)
    second = await to_test(client, worker, caller, INTAKE, number=second)
    shadow = await complete_shadow(worker, INTAKE, second, caller.now)
    current = await detail(client, INTAKE, second)
    caller.use("admin2")
    promoted = await client.post(
        f"{nb(INTAKE)}/versions/{second}/promote-prod", json=promote_body(current, shadow)
    )
    assert promoted.status_code == 200, promoted.text
    caller.use("pfrei")
    marked = await client.post(
        f"{nb(INTAKE)}/versions/{second}/mark-degraded", json={"reason": "canary failed"}
    )
    assert marked.status_code == 200, marked.text
    caller.use("admin3")
    status, answer, seen = await post_and_read(
        routes_only,
        f"{nb(INTAKE)}/rollback",
        {"fromVersion": second, "toVersion": first, "justification": JUSTIFICATION},
        status_of(engine, INTAKE, first),
    )
    assert (status, value_at(answer, "prodVersion")) == (200, first), answer
    assert seen == "in_prod"


def events_of(engine: AsyncEngine, event_type: str) -> Read:
    """How many outbox events of ``event_type`` there are, read as ``app_rw`` in system
    scope (events without a ticket are visible only there)."""

    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            await other.execute(text("SET LOCAL ROLE app_rw"))
            await other.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
            found = await other.scalar(
                select(func.count())
                .select_from(db.OutboxEvent)
                .where(db.OutboxEvent.event_type == event_type)
            )
            return str(found)

    return read


def mode_of(engine: AsyncEngine) -> Read:
    """The latest switch of Detection: its mode (none is ``legacy``)."""

    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(db.CapabilitySwitchRow.mode)
                .where(db.CapabilitySwitchRow.capability == Capability.DETECTION)
                .order_by(db.CapabilitySwitchRow.switched_at.desc())
                .limit(1)
            )
            return None if found is None else found.value

    return read


async def test_the_equivalence_run_request_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
) -> None:
    version = await flow_to_prod(client, worker, caller, GOLD)
    caller.use("admin1")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/capabilities/{CAPABILITY}/equivalence-runs",
        {"goldVersion": version, "justification": JUSTIFICATION},
        events_of(engine, AUDIT_EQUIVALENCE_REQUESTED),
    )
    assert (status, value_at(answer, "status")) == (202, "running"), answer
    assert seen == "1"


async def test_the_switch_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
) -> None:
    version = await flow_to_prod(client, worker, caller, GOLD)
    run = await equivalence_passed(worker, version, caller.now, by="admin1")
    caller.use("admin2")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/capabilities/{CAPABILITY}/switch",
        {
            "mode": "gold",
            "goldVersion": version,
            "equivalenceRunId": run,
            "justification": JUSTIFICATION,
        },
        mode_of(engine),
    )
    assert (status, value_at(answer, "mode")) == (200, "gold"), answer
    assert seen == "gold"
