"""BD-015: the flow routes the pages refetch after are committed before the answer leaves,
as the notebook and connector life cycle (BD-011, BD-012).

The capability page's "Sync from repository" (``apps/web/src/capabilities/api.ts``) calls
``syncFlowVersions`` first and refreshes every capability query; the flow pages
(``apps/web/src/flows/api.ts``, ``contentApi.ts``, ``reprocessApi.ts``) invalidate the flows,
their content tests or their reprocess runs after a deploy, a promotion, an enable or
disable, scenario runs, a shadow run (``capabilities/versions.tsx`` also refetches the gate)
and a reprocess request or decision, and after a rollback (``rollbackFlow``, FT-002); the
refetch must find the change. Each test drives a fresh copy of the database (the people
only) and a flow repository with Defender XDR to the step before the route, then reads
the change on a second connection while the route's answer is being sent
(``committing.post_and_read``). The steps are KN-014's and LV-012's (``tests/flows``),
restated here on this folder's world.
"""

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from decimal import Decimal
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from knots.notebook import sha256
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.canary import routes as canary_routes
from vibesoar_api.flows import routes as flow_routes
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel import db as kernel_db
from vibesoar_api.kernel.errors import install_error_handlers
from vibesoar_api.kernel.principal import get_principal
from vibesoar_api.tickets.deps import get_now
from vibesoar_contracts.content_tests import (
    DEFAULT_SHADOW_BATCHES,
    ScenarioEnvironment,
    ScenarioRunStatus,
    ShadowRunStatus,
)
from vibesoar_contracts.flows import FlowRunStatus, FlowVersionStatus, RunEnvironment
from vibesoar_contracts.layers import BronzeOutcome, BronzeStep
from vibesoar_db import models as db
from vibesoar_db.settings import sqlalchemy_url
from vibesoar_layers.bronze import BronzeItem, BronzeWriter
from vibesoar_layers.settings import BronzeSettings

from .committing import Read, as_dict, as_list, autocommit_session, cloned_database, post_and_read
from .conftest import NOW, Caller, Repo, scratch_database, seed
from .content import ROOT

XDR = "defender-xdr"
SHIPPED_FLOW = ROOT / "flows" / XDR
SCENARIOS = sorted(p.stem for p in (SHIPPED_FLOW / "scenarios").glob("*.yaml"))
REASON = {"reason": "Go live with the reviewed flow"}
JUSTIFICATION = "Defender XDR v1 rejected medium alerts after the vendor's schema change"

Json = dict[str, object]


@pytest.fixture(scope="module")
def template_url() -> Iterator[str]:
    yield from scratch_database("bd015fl")


@pytest.fixture(scope="module")
def seeded() -> list[bool]:
    return []


@pytest.fixture
async def engine(
    template_url: str, seeded: list[bool], monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[AsyncEngine]:
    """The production session dependency on a fresh copy of the seeded world: the people."""
    async with cloned_database(template_url, seeded, seed) as url:
        created = create_async_engine(sqlalchemy_url(url), poolclass=NullPool)
        monkeypatch.setattr(kernel_db, "_engine", created)
        try:
            yield created
        finally:
            await created.dispose()


@pytest.fixture
def flows(tmp_path: Path) -> Repo:
    """The Defender XDR flow with its test and scenarios, committed by admin1."""
    path = tmp_path / "flows-repo"
    path.mkdir()
    repo = Repo(path)
    repo.git("init", "-q", "-b", "main")
    for file in sorted(SHIPPED_FLOW.rglob("*")):
        if file.is_file():
            repo.write(f"flows/{XDR}/{file.relative_to(SHIPPED_FLOW)}", file.read_bytes())
    repo.commit("Defender XDR flow with scenarios")
    return repo


@pytest.fixture
def routes_only(engine: AsyncEngine, caller: Caller, flows: Repo, canaries: Path) -> FastAPI:
    """The flow routes, and the canary routes for ``rollbackFlow`` (FT-002)."""
    application = FastAPI()
    install_error_handlers(application)
    application.include_router(flow_routes.router)
    application.include_router(canary_routes.router)
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(
        repository=flows.path, canary_definitions=canaries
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


async def sync(client: httpx.AsyncClient) -> None:
    response = await client.post("/flows/sync")
    assert response.status_code == 200, response.text


async def version_of(client: httpx.AsyncClient, number: int) -> Json:
    response = await client.get(f"/flows/{XDR}")
    assert response.status_code == 200, response.text
    for found in as_list(as_dict(response.json())["versions"]):
        version = as_dict(found)
        if version["version"] == number:
            return version
    raise AssertionError(number)


def commit_of(version: Json) -> str:
    commit = version["commitSha"]
    assert isinstance(commit, str)
    return commit


async def mark_tested(worker: AsyncSession, number: int) -> None:
    """What the worker's test job stores (``store_report``): passed, full coverage."""
    await worker.execute(
        update(db.FlowVersion)
        .where(db.FlowVersion.flow_id == XDR, db.FlowVersion.version == number)
        .values(
            test_passed=True,
            tests_run=4,
            tests_failed=0,
            coverage_percent=Decimal("100.0"),
            test_ran_at=NOW,
            test_summary="PASSED",
            status=FlowVersionStatus.TESTED,
        )
    )


async def ran_clean(worker: AsyncSession, number: int, commit: str) -> None:
    """Passing TEST scenario runs of every scenario and a clean TEST pipeline run, as the
    worker records them: the promotion gate's TEST evidence."""
    for path in sorted((SHIPPED_FLOW / "scenarios").glob("*.yaml")):
        worker.add(
            db.ScenarioRun(
                id=uuid.uuid4(),
                flow_id=XDR,
                version=number,
                commit_sha=commit,
                scenario_id=path.stem,
                scenario_sha256=sha256(path.read_bytes()),
                environment=ScenarioEnvironment.TEST,
                status=ScenarioRunStatus.PASSED,
                started_at=NOW - timedelta(minutes=2),
                ended_at=NOW - timedelta(minutes=1),
                failures=[],
            )
        )
    worker.add(
        db.FlowRun(
            id=uuid.uuid4(),
            flow_id=XDR,
            version=number,
            environment=RunEnvironment.TEST,
            started_at=NOW - timedelta(minutes=2),
            ended_at=NOW - timedelta(minutes=1),
            status=FlowRunStatus.SUCCEEDED,
            input_count=10,
            output_count=10,
            rejected_count=0,
        )
    )
    await worker.flush()


async def deploy(client: httpx.AsyncClient, version: Json) -> None:
    response = await client.post(
        f"/flows/{XDR}/versions/{version['version']}/deploy-test",
        json={"commitSha": commit_of(version)},
    )
    assert response.status_code == 200, response.text


def promote_body(version: Json, shadow: tuple[str, ...] = ()) -> Json:
    return {
        "commitSha": version["commitSha"],
        "notebookSha256": version["notebookSha256"],
        "testSha256": version["testSha256"],
        "note": "Reviewed the diff, the test and the report",
        "reviewedShadowRunIds": list(shadow),
    }


async def promote(client: httpx.AsyncClient, version: Json, shadow: tuple[str, ...] = ()) -> None:
    response = await client.post(
        f"/flows/{XDR}/versions/{version['version']}/promote-prod",
        json=promote_body(version, shadow),
    )
    assert response.status_code == 200, response.text


async def in_test(
    client: httpx.AsyncClient, worker: AsyncSession, caller: Caller, number: int = 1
) -> Json:
    """Synced, tested and deployed by admin1, the author."""
    caller.use("admin1")
    await sync(client)
    await mark_tested(worker, number)
    version = await version_of(client, number)
    await deploy(client, version)
    return await version_of(client, number)


async def first_in_prod(client: httpx.AsyncClient, worker: AsyncSession, caller: Caller) -> Json:
    """Version 1 in PROD, promoted by admin2; the flow still disabled."""
    version = await in_test(client, worker, caller)
    await ran_clean(worker, 1, commit_of(version))
    caller.use("admin2")
    await promote(client, version)
    return version


async def enabled(client: httpx.AsyncClient, worker: AsyncSession, caller: Caller) -> None:
    await first_in_prod(client, worker, caller)
    caller.use("admin1")
    response = await client.post(f"/flows/{XDR}/enable", json=REASON)
    assert response.status_code == 200, response.text


async def second_in_test(
    client: httpx.AsyncClient, worker: AsyncSession, caller: Caller, flows: Repo
) -> Json:
    """Version 1 in PROD (enabled), version 2 (a changed test) in TEST with a clean run."""
    await enabled(client, worker, caller)
    test = f"flows/{XDR}/test_flow.py"
    flows.write(test, (flows.path / test).read_bytes() + b"\n")
    flows.commit("Second version")
    second = await in_test(client, worker, caller, number=2)
    await ran_clean(worker, 2, commit_of(second))
    return second


async def shadow_reviewed(worker: AsyncSession, candidate: Json) -> str:
    """A completed shadow run of version 2 against version 1, all records the same."""
    row = db.ShadowRun(
        id=uuid.uuid4(),
        flow_id=XDR,
        candidate_version=2,
        candidate_commit_sha=commit_of(candidate),
        prod_version=1,
        status=ShadowRunStatus.COMPLETED,
        started_at=NOW - timedelta(minutes=30),
        ended_at=NOW - timedelta(minutes=5),
        batches_planned=DEFAULT_SHADOW_BATCHES,
        batches=DEFAULT_SHADOW_BATCHES,
        same=120,
        changed=0,
        new=0,
        missing=0,
        changed_fields=[],
    )
    worker.add(row)
    await worker.flush()
    return str(row.id)


async def rejected_by_first(engine: AsyncEngine, count: int) -> None:
    """Items PROD version 1 rejected two hours ago, written to Bronze as the intake does
    (``app_rw`` in system scope, one transaction)."""
    items = [
        BronzeItem(
            id=uuid.uuid4(),
            source_id=XDR,
            event_kind="alert",
            occurred_at=NOW - timedelta(hours=2, minutes=5),
            received_at=NOW - timedelta(hours=2),
            outcome=BronzeOutcome.REJECTED,
            step=BronzeStep.FLOW,
            transport_id=f"x-bd015-{i}",
            payload={"id": f"da-bd015-{i}", "severity": "medium"},
            reason="schema",
            flow_id=XDR,
            flow_version=1,
        )
        for i in range(count)
    ]
    async with AsyncSession(engine, expire_on_commit=False) as s:
        await s.execute(text("SET LOCAL ROLE app_rw"))
        await s.execute(text("SELECT set_config('vibesoar.system_scope', 'on', true)"))
        await BronzeWriter(BronzeSettings(enabled=True)).write(s, items)
        await s.commit()


async def fixed_in_prod(
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    flows: Repo,
) -> None:
    """Version 1 rejected items and is retired; version 2 in PROD (promoted by admin3)."""
    second = await second_in_test(client, worker, caller, flows)
    shadow = await shadow_reviewed(worker, second)
    caller.use("admin3")
    await promote(client, second, (shadow,))
    await rejected_by_first(engine, 3)


def reprocess_body() -> Json:
    return {
        "window": {
            "from": (NOW - timedelta(hours=3)).isoformat(),
            "to": NOW.isoformat(),
        },
        "reasonCode": "vendor_schema_change",
        "justification": JUSTIFICATION,
        "flowVersion": 2,
    }


async def requested(client: httpx.AsyncClient, caller: Caller) -> str:
    caller.use("admin1")
    response = await client.post(f"/flows/{XDR}/reprocess-runs", json=reprocess_body())
    assert response.status_code == 201, response.text
    run_id = as_dict(response.json())["id"]
    assert isinstance(run_id, str)
    return run_id


def latest_version(engine: AsyncEngine) -> Read:
    """Read on a new connection each time (the engine has no pool), as the next request."""

    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(func.max(db.FlowVersion.version)).where(db.FlowVersion.flow_id == XDR)
            )
            return None if found is None else str(found)

    return read


def status_of(engine: AsyncEngine, number: int) -> Read:
    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(db.FlowVersion.status).where(
                    db.FlowVersion.flow_id == XDR, db.FlowVersion.version == number
                )
            )
            return None if found is None else found.value

    return read


def enabled_of(engine: AsyncEngine) -> Read:
    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(select(db.Flow.enabled).where(db.Flow.id == XDR))
            return None if found is None else str(found)

    return read


def scenario_runs_of(engine: AsyncEngine, number: int) -> Read:
    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(func.count())
                .select_from(db.ScenarioRun)
                .where(db.ScenarioRun.flow_id == XDR, db.ScenarioRun.version == number)
            )
            return str(found)

    return read


def latest_shadow_run(engine: AsyncEngine) -> Read:
    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(db.ShadowRun.id)
                .where(db.ShadowRun.flow_id == XDR, db.ShadowRun.status == ShadowRunStatus.RUNNING)
                .limit(1)
            )
            return None if found is None else str(found)

    return read


def latest_reprocess_run(engine: AsyncEngine) -> Read:
    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(db.ReprocessRun.id)
                .where(db.ReprocessRun.flow_id == XDR)
                .order_by(db.ReprocessRun.requested_at.desc(), db.ReprocessRun.id.desc())
                .limit(1)
            )
            return None if found is None else str(found)

    return read


def reprocess_status_of(engine: AsyncEngine, run_id: str) -> Read:
    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            found = await other.scalar(
                select(db.ReprocessRun.status).where(db.ReprocessRun.id == uuid.UUID(run_id))
            )
            return None if found is None else found.value

    return read


async def test_the_flow_sync_is_read_back_at_once(
    routes_only: FastAPI, engine: AsyncEngine, caller: Caller
) -> None:
    caller.use("admin1")
    status, answer, seen = await post_and_read(
        routes_only, "/flows/sync", {}, latest_version(engine)
    )
    assert status == 200, answer
    numbers = [
        as_dict(r)["version"]
        for r in as_list(as_dict(answer)["registered"])
        if as_dict(r)["flowId"] == XDR
    ]
    assert numbers == [1], answer
    assert seen == "1"


async def test_the_flow_deploy_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
) -> None:
    caller.use("admin1")
    await sync(client)
    await mark_tested(worker, 1)
    version = await version_of(client, 1)
    status, answer, seen = await post_and_read(
        routes_only,
        f"/flows/{XDR}/versions/1/deploy-test",
        {"commitSha": commit_of(version)},
        status_of(engine, 1),
    )
    assert (status, as_dict(answer)["status"]) == (200, "in_test"), answer
    assert seen == "in_test"


async def test_the_flow_promotion_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
) -> None:
    version = await in_test(client, worker, caller)
    await ran_clean(worker, 1, commit_of(version))
    caller.use("admin2")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/flows/{XDR}/versions/1/promote-prod",
        promote_body(version),
        status_of(engine, 1),
    )
    assert (status, as_dict(answer)["status"]) == (200, "in_prod"), answer
    assert seen == "in_prod"


async def test_the_enable_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
) -> None:
    await first_in_prod(client, worker, caller)
    caller.use("admin1")
    status, answer, seen = await post_and_read(
        routes_only, f"/flows/{XDR}/enable", REASON, enabled_of(engine)
    )
    assert (status, as_dict(answer)["enabled"]) == (200, True), answer
    assert seen == "True"


async def test_the_disable_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
) -> None:
    await enabled(client, worker, caller)
    status, answer, seen = await post_and_read(
        routes_only, f"/flows/{XDR}/disable", REASON, enabled_of(engine)
    )
    assert (status, as_dict(answer)["enabled"]) == (200, False), answer
    assert seen == "False"


async def test_the_scenario_runs_are_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
) -> None:
    version = await in_test(client, worker, caller)
    caller.use("admin2")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/flows/{XDR}/versions/1/scenario-runs",
        {"commitSha": commit_of(version)},
        scenario_runs_of(engine, 1),
    )
    assert status == 202, answer
    assert sorted(str(as_dict(r)["scenarioId"]) for r in as_list(answer)) == SCENARIOS
    assert seen == str(len(SCENARIOS))


async def test_the_shadow_run_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    flows: Repo,
) -> None:
    second = await second_in_test(client, worker, caller, flows)
    caller.use("admin3")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/flows/{XDR}/versions/2/shadow-runs",
        {"commitSha": commit_of(second)},
        latest_shadow_run(engine),
    )
    assert (status, as_dict(answer)["status"]) == (202, "running"), answer
    assert seen == as_dict(answer)["id"]


async def test_the_reprocess_request_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    flows: Repo,
) -> None:
    await fixed_in_prod(client, worker, engine, caller, flows)
    caller.use("admin1")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/flows/{XDR}/reprocess-runs",
        reprocess_body(),
        latest_reprocess_run(engine),
    )
    assert (status, as_dict(answer)["status"]) == (201, "requested"), answer
    assert seen == as_dict(answer)["id"]


async def test_the_reprocess_approval_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    flows: Repo,
) -> None:
    await fixed_in_prod(client, worker, engine, caller, flows)
    run_id = await requested(client, caller)
    caller.use("pfrei")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/reprocess-runs/{run_id}/approve",
        {"flowVersion": 2, "note": "Checked the fix"},
        reprocess_status_of(engine, run_id),
    )
    assert (status, as_dict(answer)["status"]) == (200, "approved"), answer
    assert seen == "approved"


async def test_the_reprocess_rejection_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    flows: Repo,
) -> None:
    await fixed_in_prod(client, worker, engine, caller, flows)
    run_id = await requested(client, caller)
    caller.use("pkeller")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/reprocess-runs/{run_id}/reject",
        {"flowVersion": 2},
        reprocess_status_of(engine, run_id),
    )
    assert (status, as_dict(answer)["status"]) == (200, "rejected"), answer
    assert seen == "rejected"


async def test_the_flow_rollback_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    flows: Repo,
) -> None:
    """FT-002: version 2 in PROD fails its canary (the worker marks it degraded); any
    platform admin rolls PROD back to version 1, and the flow page refetches."""
    await fixed_in_prod(client, worker, engine, caller, flows)
    await worker.execute(
        update(db.FlowVersion)
        .where(db.FlowVersion.flow_id == XDR, db.FlowVersion.version == 2)
        .values(
            status=FlowVersionStatus.DEGRADED,
            degraded_at=NOW + timedelta(minutes=1),
            degraded_canary_run_id=uuid.uuid4(),
        )
    )
    caller.use("admin1")
    status, answer, seen = await post_and_read(
        routes_only,
        f"/flows/{XDR}/rollback",
        {"fromVersion": 2, "toVersion": 1, "reason": "The canary failed after the promotion"},
        status_of(engine, 1),
    )
    assert (status, as_dict(answer)["prodVersion"]) == (200, 1), answer
    assert seen == "in_prod"
