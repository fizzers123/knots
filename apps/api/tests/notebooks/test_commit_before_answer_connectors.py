"""BD-012: the connector life-cycle routes the connector pages refetch after are committed
before the answer leaves, as the emergency stop and resume (BD-011).

The pages (``apps/web/src/connectors/api.ts``) invalidate every connector query after a
sync, a test run, a deploy, scenario runs, an owner approval, a promotion, a degraded mark
and a rollback; the refetch must find the change. Each test drives a fresh copy of the
database (the people, Defender XDR and Defender for Endpoint v1 in PROD) to the step before
the route, then reads the change on a second connection while the route's answer is being
sent (``committing.post_and_read``). The steps are CN-020's (``tests/connector_content/
helpers.py``), restated here on this folder's world.
"""

import shutil
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select, update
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
from vibesoar_api.tickets.deps import get_now
from vibesoar_contracts.connector_content import (
    ConnectorCheckKind,
    ConnectorRunStatus,
    ConnectorShadowKind,
    ConnectorShadowStatus,
)
from vibesoar_db import models as db
from vibesoar_db.settings import sqlalchemy_url

from .committing import (
    Read,
    as_list,
    autocommit_session,
    cloned_database,
    post_and_read,
    value_at,
)
from .conftest import JUSTIFICATION, NOW, PROMOTION, Caller, Repo, scratch_database, seed

XDR = "defender-xdr"
MDE = "defender-endpoint"
READ_BEFORE = 'payload: { from: "", drop: [/@knots.event] }'
READ_AFTER = 'payload: { from: "" }'
"""A read-only change of Defender XDR (CN-020's)."""
BLOCK_BEFORE = "endpoint.block_ioc: { request: action }"
BLOCK_AFTER = "endpoint.block_ioc: { request: action, riskClass: critical }"
"""An action change of Defender for Endpoint: it needs the owner team (CN-020's)."""

Json = dict[str, object]


@pytest.fixture(scope="module")
def template_url() -> Iterator[str]:
    yield from scratch_database("bd012cn")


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
    """The production session dependency on a fresh copy of the seeded world."""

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
def definitions(tmp_path: Path, connector_dir: Path) -> Repo:
    """The demo reset's state: the shipped baseline committed unchanged by admin1."""
    path = tmp_path / "definitions"
    path.mkdir()
    repo = Repo(path)
    repo.git("init", "-q", "-b", "main")
    shutil.copytree(connector_dir, path / "connectors")
    repo.commit("connectors: the shipped baseline")
    return repo


@pytest.fixture
def routes_only(
    engine: AsyncEngine,
    caller: Caller,
    definitions: Repo,
    content_settings: ConnectorContentSettings,
) -> FastAPI:
    application = FastAPI()
    install_error_handlers(application)
    application.include_router(connector_routes.router)
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(
        repository=definitions.path
    )
    application.dependency_overrides[get_connector_settings] = lambda: content_settings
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


def status_of(engine: AsyncEngine, connector_id: str, number: int) -> Read:
    """Read on a new connection each time (the engine has no pool), as the next request."""

    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(db.ConnectorVersion.status).where(
                    db.ConnectorVersion.connector_id == connector_id,
                    db.ConnectorVersion.version == number,
                )
            )
            return None if found is None else found.value

    return read


def latest_of(engine: AsyncEngine, connector_id: str) -> Read:
    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(func.max(db.ConnectorVersion.version)).where(
                    db.ConnectorVersion.connector_id == connector_id
                )
            )
            return None if found is None else str(found)

    return read


def running_of(
    engine: AsyncEngine,
    table: type[db.ConnectorTestRun] | type[db.ConnectorScenarioRun],
    version_id: uuid.UUID,
) -> Read:
    """The running runs of ``table`` on the version ``version_id``."""

    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(func.count())
                .select_from(table)
                .where(table.version_id == version_id, table.status == ConnectorRunStatus.RUNNING)
            )
            return str(found or 0)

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


def edit(repo: Repo, connector_id: str, old: str, new: str) -> None:
    target = repo.path / "connectors" / connector_id / "connector.yaml"
    before = target.read_text()
    assert old in before, (connector_id, old)
    target.write_text(before.replace(old, new, 1))


async def row(session: AsyncSession, connector_id: str, number: int) -> db.ConnectorVersion:
    found = await session.scalar(
        select(db.ConnectorVersion)
        .where(
            db.ConnectorVersion.connector_id == connector_id,
            db.ConnectorVersion.version == number,
        )
        .execution_options(populate_existing=True)
    )
    assert found is not None
    return found


async def sync(client: httpx.AsyncClient, connector_id: str) -> int:
    response = await client.post("/connectors/definitions/sync")
    assert response.status_code == 200, response.text
    registered = [r for r in response.json()["registered"] if r["connectorId"] == connector_id]
    number = registered[-1]["version"]
    assert isinstance(number, int)
    return number


async def version(client: httpx.AsyncClient, connector_id: str, number: int) -> Json:
    response = await client.get(f"/connectors/{connector_id}/versions/{number}")
    assert response.status_code == 200, response.text
    found: Json = response.json()["version"]
    return found


async def pass_tests(session: AsyncSession, connector_id: str, number: int, now: datetime) -> None:
    """The worker's replay and script tests (CN-022, CN-023) on the queued runs."""
    target = await row(session, connector_id, number)
    await session.execute(
        update(db.ConnectorTestRun)
        .where(
            db.ConnectorTestRun.version_id == target.id,
            db.ConnectorTestRun.status == ConnectorRunStatus.RUNNING,
        )
        .values(
            status=ConnectorRunStatus.PASSED,
            tests_total=4,
            tests_passed=4,
            tests_failed=0,
            failed_test_ids=[],
            finished_at=now + timedelta(seconds=5),
        )
        .execution_options(synchronize_session=False)
    )
    session.add(
        db.ConnectorCheck(
            version_id=target.id,
            kind=ConnectorCheckKind.REPLAY,
            passed=True,
            compiled_sha256=target.compiled_sha256,
            failures=[],
            failure_count=0,
            checked_at=now + timedelta(seconds=5),
        )
    )
    await session.flush()


async def pass_scenarios(
    session: AsyncSession, connector_id: str, number: int, now: datetime
) -> None:
    """The worker's generated checks and author scenarios in a TEST tenant (CN-022)."""
    target = await row(session, connector_id, number)
    await session.execute(
        update(db.ConnectorScenarioRun)
        .where(
            db.ConnectorScenarioRun.version_id == target.id,
            db.ConnectorScenarioRun.status == ConnectorRunStatus.RUNNING,
        )
        .values(
            status=ConnectorRunStatus.PASSED, failures=[], finished_at=now + timedelta(seconds=30)
        )
        .execution_options(synchronize_session=False)
    )
    await session.flush()


async def complete_shadow(
    session: AsyncSession, connector_id: str, number: int, now: datetime
) -> list[str]:
    """The worker's read shadow (CN-021) after three polls; returns the run ids."""
    target = await row(session, connector_id, number)
    runs = list(
        await session.scalars(
            select(db.ConnectorShadowRun).where(
                db.ConnectorShadowRun.version_id == target.id,
                db.ConnectorShadowRun.status == ConnectorShadowStatus.RUNNING,
            )
        )
    )
    for run in runs:
        values: dict[str, object] = {
            "status": ConnectorShadowStatus.COMPLETED,
            "ended_at": now + timedelta(hours=1),
        }
        if run.kind is ConnectorShadowKind.READ:
            values |= {"polls": 3, "same_count": 120, "missing_count": 0}
        await session.execute(
            update(db.ConnectorShadowRun)
            .where(db.ConnectorShadowRun.id == run.id)
            .values(values)
            .execution_options(synchronize_session=False)
        )
    await session.flush()
    return [str(r.id) for r in runs]


def deploy_body(current: Json) -> Json:
    return {
        "commitSha": current["commitSha"],
        "contentSha256": current["contentSha256"],
        "note": "change",
        "justification": JUSTIFICATION,
    }


def promote_body(current: Json, shadow: list[str]) -> Json:
    return {
        "commitSha": current["commitSha"],
        "contentSha256": current["contentSha256"],
        "compiledSha256": current["compiledSha256"],
        "scriptHashes": current["scriptHashes"],
        "reviewedShadowRunIds": shadow,
        "justification": PROMOTION,
        "restorePrevious": "allowed",
        "note": "reviewed the diff, the tests and the shadow",
    }


async def synced(
    client: httpx.AsyncClient, worker: AsyncSession, caller: Caller, repo: Repo, connector_id: str
) -> int:
    """Commit what ``repo`` holds, sync as admin1 and pass the sync's tests."""
    repo.commit("connector change")
    caller.use("admin1")
    number = await sync(client, connector_id)
    await pass_tests(worker, connector_id, number, caller.now)
    return number


async def to_test(
    client: httpx.AsyncClient, worker: AsyncSession, caller: Caller, repo: Repo, connector_id: str
) -> int:
    """Sync, pass the tests, deploy and pass the scenarios."""
    number = await synced(client, worker, caller, repo, connector_id)
    current = await version(client, connector_id, number)
    response = await client.post(
        f"/connectors/{connector_id}/versions/{number}/deploy-test", json=deploy_body(current)
    )
    assert response.status_code == 200, response.text
    await pass_scenarios(worker, connector_id, number, caller.now)
    return number


async def to_prod(
    client: httpx.AsyncClient, worker: AsyncSession, caller: Caller, repo: Repo
) -> int:
    """Defender XDR's read-only change in PROD, promoted by a second admin."""
    edit(repo, XDR, READ_BEFORE, READ_AFTER)
    number = await to_test(client, worker, caller, repo, XDR)
    shadow = await complete_shadow(worker, XDR, number, caller.now)
    current = await version(client, XDR, number)
    caller.use("admin2")
    response = await client.post(
        f"/connectors/{XDR}/versions/{number}/promote-prod", json=promote_body(current, shadow)
    )
    assert response.status_code == 200, response.text
    return number


async def degrade(client: httpx.AsyncClient, caller: Caller, number: int) -> None:
    caller.later(hours=1)
    caller.use("pfrei")
    response = await client.post(
        f"/connectors/{XDR}/versions/{number}/mark-degraded",
        json={"reason": "the canary of the XDR flow failed"},
    )
    assert response.status_code == 200, response.text


async def test_the_sync_is_read_back_at_once(
    routes_only: FastAPI, engine: AsyncEngine, caller: Caller, definitions: Repo
) -> None:
    edit(definitions, XDR, READ_BEFORE, READ_AFTER)
    definitions.commit("xdr: keep the annotation")
    caller.use("admin1")
    status, answer, seen = await post_and_read(
        routes_only, "/connectors/definitions/sync", {}, latest_of(engine, XDR)
    )
    assert status == 200, answer
    numbers = [
        r["version"]
        for r in as_list(value_at(answer, "registered"))
        if isinstance(r, dict) and r["connectorId"] == XDR
    ]
    assert numbers == [2], answer
    assert seen == "2"


async def test_the_test_run_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    definitions: Repo,
) -> None:
    edit(definitions, XDR, READ_BEFORE, READ_AFTER)
    number = await synced(client, worker, caller, definitions, XDR)
    current = await version(client, XDR, number)
    status, answer, seen = await post_and_read(
        routes_only,
        f"/connectors/{XDR}/versions/{number}/test-runs",
        {"compiledSha256": current["compiledSha256"]},
        running_of(engine, db.ConnectorTestRun, (await row(worker, XDR, number)).id),
    )
    assert (status, value_at(answer, "status")) == (202, "running"), answer
    assert seen == "1"


async def test_the_deploy_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    definitions: Repo,
) -> None:
    edit(definitions, XDR, READ_BEFORE, READ_AFTER)
    number = await synced(client, worker, caller, definitions, XDR)
    current = await version(client, XDR, number)
    status, answer, seen = await post_and_read(
        routes_only,
        f"/connectors/{XDR}/versions/{number}/deploy-test",
        deploy_body(current),
        status_of(engine, XDR, number),
    )
    assert (status, value_at(answer, "status")) == (200, "in_test"), answer
    assert seen == "in_test"


async def test_the_scenario_runs_are_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    definitions: Repo,
) -> None:
    edit(definitions, MDE, BLOCK_BEFORE, BLOCK_AFTER)
    number = await to_test(client, worker, caller, definitions, MDE)
    current = await version(client, MDE, number)
    status, answer, seen = await post_and_read(
        routes_only,
        f"/connectors/{MDE}/versions/{number}/scenario-runs",
        {"commitSha": current["commitSha"]},
        running_of(engine, db.ConnectorScenarioRun, (await row(worker, MDE, number)).id),
    )
    assert status == 202, answer
    runs = as_list(answer)
    assert runs, answer
    assert seen == str(len(runs))


async def test_the_owner_approval_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    definitions: Repo,
) -> None:
    edit(definitions, MDE, BLOCK_BEFORE, BLOCK_AFTER)
    number = await to_test(client, worker, caller, definitions, MDE)
    current = await version(client, MDE, number)
    caller.use("sbrunner")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/connectors/{MDE}/versions/{number}/approve-owner",
        {
            "contentSha256": current["contentSha256"],
            "compiledSha256": current["compiledSha256"],
            "scriptHashes": current["scriptHashes"],
            "note": "the CISO office agrees with the action change",
        },
        latest_approval(engine),
    )
    assert status == 200, answer
    assert seen == value_at(answer, "id")


async def test_the_promotion_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    definitions: Repo,
) -> None:
    edit(definitions, XDR, READ_BEFORE, READ_AFTER)
    number = await to_test(client, worker, caller, definitions, XDR)
    shadow = await complete_shadow(worker, XDR, number, caller.now)
    current = await version(client, XDR, number)
    caller.use("admin2")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/connectors/{XDR}/versions/{number}/promote-prod",
        promote_body(current, shadow),
        status_of(engine, XDR, number),
    )
    assert (status, value_at(answer, "status")) == (200, "in_prod"), answer
    assert seen == "in_prod"


async def test_the_degraded_mark_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    definitions: Repo,
) -> None:
    number = await to_prod(client, worker, caller, definitions)
    caller.later(hours=1)
    caller.use("pfrei")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/connectors/{XDR}/versions/{number}/mark-degraded",
        {"reason": "the canary of the XDR flow failed"},
        status_of(engine, XDR, number),
    )
    assert (status, value_at(answer, "status")) == (200, "degraded"), answer
    assert seen == "degraded"


async def test_the_rollback_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    definitions: Repo,
) -> None:
    number = await to_prod(client, worker, caller, definitions)
    await degrade(client, caller, number)
    caller.use("admin1")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/connectors/{XDR}/rollback",
        {"fromVersion": number, "toVersion": 1, "reason": "alerts are missing"},
        status_of(engine, XDR, 1),
    )
    assert (status, value_at(answer, "prod", "version")) == (200, 1), answer
    assert seen == "in_prod"
