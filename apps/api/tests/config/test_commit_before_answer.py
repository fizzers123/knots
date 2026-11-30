"""FT-002: the configuration life-cycle routes are committed before the answer leaves, as
the notebook, connector and flow life cycles (BD-011, BD-012, BD-015).

The Platform, Access page (``apps/web/src/config/api.ts``) refetches the domain, its versions,
the version's checks, impact and gate after a sync, an access test run, a deploy, an
impact computation, an owner approval, a promotion, a degraded mark, a rollback and a
proposal of the matrix editor; the refetch must find the change. Each test drives a
fresh copy of the database (this folder's people and the baseline as version 1) to the
step before the route, then reads the change on a second connection while the route's
answer is being sent (``committing.post_and_read``). Before FT-002 the request's session
committed only after the answer, and every one of these reads found the old state.
"""

from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from datetime import timedelta

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from vibesoar_api.config import routes as config_routes
from vibesoar_api.config.activation import ensure_baseline
from vibesoar_api.config.settings import ConfigApiSettings, get_config_settings
from vibesoar_api.config_editor import routes as editor_routes
from vibesoar_api.config_editor.settings import EditorMode, EditorSettings
from vibesoar_api.config_editor.writer import install as install_editor
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel import db as kernel_db
from vibesoar_api.kernel.errors import install_error_handlers
from vibesoar_api.kernel.principal import get_principal
from vibesoar_api.tickets.deps import get_now
from vibesoar_contracts.config import ConfigDomainId
from vibesoar_contracts.enums import ApprovalSubjectType
from vibesoar_db import models as db
from vibesoar_db.settings import sqlalchemy_url

from .committing import Read, as_dict, autocommit_session, cloned_database, post_and_read
from .committing import value_at as value
from .conftest import JUSTIFICATION, NOW, Caller, Repo, scratch_database, seed
from .helpers import (
    HR_AFTER,
    HR_BEFORE,
    STATS_GONE,
    STATS_LINE,
    complete_shadow,
    deploy,
    impact,
    promote_body,
    sync,
    to_prod,
    version,
)

RBAC = "/config/rbac"
Json = dict[str, object]


@pytest.fixture(scope="module")
def template_url() -> Iterator[str]:
    yield from scratch_database("ft002cf")


@pytest.fixture(scope="module")
def seeded() -> list[bool]:
    return []


async def _world(s: AsyncSession) -> None:
    """This folder's world (``conftest.session``): the people, the baseline as v1."""
    await seed(s)
    await s.execute(text("SET LOCAL ROLE app_rw"))
    await ensure_baseline(s, NOW - timedelta(days=30))


@pytest.fixture
async def engine(
    template_url: str, seeded: list[bool], monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[AsyncEngine]:
    """The production session dependency on a fresh copy of the seeded world."""
    async with cloned_database(template_url, seeded, _world) as url:
        created = create_async_engine(sqlalchemy_url(url), poolclass=NullPool)
        monkeypatch.setattr(kernel_db, "_engine", created)
        try:
            yield created
        finally:
            await created.dispose()


@pytest.fixture
def routes_only(
    engine: AsyncEngine, caller: Caller, repo: Repo, settings: ConfigApiSettings
) -> FastAPI:
    """The configuration routes and the matrix editor's (switched on, as the demo runs
    it), without the app's middleware, so the order of answer and commit is exact."""
    application = FastAPI()
    install_error_handlers(application)
    application.include_router(config_routes.router)
    application.include_router(editor_routes.router)
    install_editor(application, EditorSettings(ui_editor=EditorMode.LOCAL))
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(
        repository=repo.path
    )
    application.dependency_overrides[get_config_settings] = lambda: settings
    return application


@pytest.fixture
async def client(routes_only: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """The steps before the route: each request is committed when it returns."""
    transport = httpx.ASGITransport(app=routes_only)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


@pytest.fixture
async def worker(engine: AsyncEngine) -> AsyncIterator[AsyncSession]:
    """The results of the loaders and the worker (shadow evaluations), committed at once."""
    async with autocommit_session(engine) as s:
        yield s


def _reading(engine: AsyncEngine, query: Callable[[AsyncSession], Awaitable[str | None]]) -> Read:
    """What a second connection reads: the engine has a ``NullPool``, so each session is a
    new connection."""

    async def read() -> str | None:
        async with AsyncSession(engine) as other:
            return await query(other)

    return read


def latest_version(engine: AsyncEngine) -> Read:
    async def query(other: AsyncSession) -> str | None:
        found = await other.scalar(
            select(func.max(db.ConfigVersion.version)).where(
                db.ConfigVersion.domain == ConfigDomainId.RBAC
            )
        )
        return None if found is None else str(found)

    return _reading(engine, query)


def status_of(engine: AsyncEngine, number: int) -> Read:
    async def query(other: AsyncSession) -> str | None:
        found = await other.scalar(
            select(db.ConfigVersion.status).where(
                db.ConfigVersion.domain == ConfigDomainId.RBAC,
                db.ConfigVersion.version == number,
            )
        )
        return None if found is None else found.value

    return _reading(engine, query)


def count_of(engine: AsyncEngine, table: type[db.AccessTestRun] | type[db.AccessImpact]) -> Read:
    async def query(other: AsyncSession) -> str | None:
        return str(await other.scalar(select(func.count()).select_from(table)))

    return _reading(engine, query)


def latest_approval(engine: AsyncEngine) -> Read:
    async def query(other: AsyncSession) -> str | None:
        found = await other.scalar(
            select(db.Approval.id)
            .where(
                db.Approval.subject_type == ApprovalSubjectType.CONFIG_VERSION,
                db.Approval.decided_at.is_not(None),
            )
            .order_by(db.Approval.decided_at.desc())
            .limit(1)
        )
        return None if found is None else str(found)

    return _reading(engine, query)


async def committed(client: httpx.AsyncClient, caller: Caller, repo: Repo) -> int:
    """The baseline with the sample suites committed by admin1 and synced: version 2."""
    repo.commit("rbac")
    caller.use("admin1")
    [registered] = await sync(client)
    number = registered["version"]
    assert isinstance(number, int)
    return number


async def in_test(client: httpx.AsyncClient, caller: Caller, repo: Repo) -> int:
    number = await committed(client, caller, repo)
    response = await deploy(client, number)
    assert response.status_code == 200, response.text
    return number


def compiled_of(detail: Json) -> str:
    found = value(detail, "version", "compiledSha256")
    assert isinstance(found, str)
    return found


async def plus_one(read: Read) -> str:
    """What ``read`` gives after the route added one row."""
    before = await read()
    assert before is not None
    return str(int(before) + 1)


async def test_the_sync_is_read_back_at_once(
    routes_only: FastAPI, engine: AsyncEngine, caller: Caller, repo: Repo
) -> None:
    repo.baseline()
    repo.commit("rbac")
    caller.use("admin1")
    status, answer, seen = await post_and_read(
        routes_only, f"{RBAC}/sync", {}, latest_version(engine)
    )
    assert status == 200, answer
    registered = value(answer, "registered")
    assert isinstance(registered, list), answer
    assert [as_dict(r)["version"] for r in registered] == [2], answer
    assert seen == "2"


async def test_the_access_test_run_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    engine: AsyncEngine,
    caller: Caller,
    repo: Repo,
) -> None:
    repo.baseline()
    number = await committed(client, caller, repo)
    runs = count_of(engine, db.AccessTestRun)
    expected = await plus_one(runs)
    status, answer, seen = await post_and_read(
        routes_only,
        f"{RBAC}/versions/{number}/access-test-runs",
        {"compiledSha256": compiled_of(await version(client, number))},
        runs,
    )
    assert (status, value(answer, "status")) == (202, "passed"), answer
    assert seen == expected


async def test_the_deploy_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    engine: AsyncEngine,
    caller: Caller,
    repo: Repo,
) -> None:
    repo.baseline()
    number = await committed(client, caller, repo)
    commit = value(await version(client, number), "version", "commitSha")
    status, answer, seen = await post_and_read(
        routes_only,
        f"{RBAC}/versions/{number}/deploy-test",
        {"commitSha": commit, "note": "change", "justification": JUSTIFICATION},
        status_of(engine, number),
    )
    assert (status, value(answer, "status")) == (200, "in_test"), answer
    assert seen == "in_test"


async def test_the_impact_computation_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    engine: AsyncEngine,
    caller: Caller,
    repo: Repo,
) -> None:
    repo.baseline()
    number = await in_test(client, caller, repo)
    reports = count_of(engine, db.AccessImpact)
    expected = await plus_one(reports)
    status, answer, seen = await post_and_read(
        routes_only, f"{RBAC}/versions/{number}/impact", {}, reports
    )
    assert status == 200, answer
    assert seen == expected


async def test_the_owner_approval_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    engine: AsyncEngine,
    caller: Caller,
    repo: Repo,
) -> None:
    """Demo v2 (C14) widens: the owner team approves it."""
    repo.baseline()
    repo.edit("attributes", HR_BEFORE, HR_AFTER)
    number = await in_test(client, caller, repo)
    detail = await version(client, number)
    report = await impact(client, number)
    caller.later(minutes=1)
    caller.use("sbrunner")
    status, answer, seen = await post_and_read(
        routes_only,
        f"{RBAC}/versions/{number}/approve-owner",
        {
            "compiledSha256": compiled_of(detail),
            "impactSha256": report["reportSha256"],
            "note": "the CISO office agrees: insider risk holds HR need-to-know",
        },
        latest_approval(engine),
    )
    assert status == 200, answer
    assert seen == value(answer, "id")


async def test_the_promotion_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    repo: Repo,
) -> None:
    repo.baseline()
    number = await in_test(client, caller, repo)
    shadow = await complete_shadow(worker, number, caller.now)
    caller.use("admin2")
    status, answer, seen = await post_and_read(
        routes_only,
        f"{RBAC}/versions/{number}/promote-prod",
        await promote_body(client, number, [shadow]),
        status_of(engine, number),
    )
    assert (status, value(answer, "status")) == (200, "in_prod"), answer
    assert seen == "in_prod"


async def test_the_degraded_mark_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    repo: Repo,
) -> None:
    """pfrei, a SOC lead, may mark the PROD version degraded."""
    repo.baseline()
    number = await to_prod(client, worker, caller, repo)
    caller.later(hours=1)
    caller.use("pfrei")
    status, answer, seen = await post_and_read(
        routes_only,
        f"{RBAC}/versions/{number}/mark-degraded",
        {"reason": "SOC leads lost the source statistics they need"},
        status_of(engine, number),
    )
    assert (status, value(answer, "status")) == (200, "degraded"), answer
    assert seen == "degraded"


async def test_the_rollback_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    repo: Repo,
) -> None:
    """v2 then v3 (SOC leads lose source statistics) in PROD; v3 degraded, rolled back."""
    repo.baseline()
    v2 = await to_prod(client, worker, caller, repo, message="v2")
    caller.later(hours=1)
    repo.edit("roles", STATS_LINE, STATS_GONE)
    v3 = await to_prod(client, worker, caller, repo, message="v3")
    caller.later(hours=1)
    caller.use("pfrei")
    marked = await client.post(
        f"{RBAC}/versions/{v3}/mark-degraded",
        json={"reason": "SOC leads lost the source statistics they need"},
    )
    assert marked.status_code == 200, marked.text
    caller.use("admin1")
    status, answer, seen = await post_and_read(
        routes_only,
        f"{RBAC}/rollback",
        {"fromVersion": v3, "toVersion": v2, "reason": "restore the statistics"},
        status_of(engine, v2),
    )
    assert status == 200, answer
    assert seen == "in_prod"


async def test_the_proposal_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    engine: AsyncEngine,
    caller: Caller,
    repo: Repo,
) -> None:
    """The matrix editor's proposal commits to git and syncs: version 3 at once."""
    repo.baseline()
    await committed(client, caller, repo)
    base = repo.git("rev-parse", "HEAD")
    path = "config/rbac/attributes.yaml"
    before = (repo.path / path).read_text()
    assert HR_BEFORE in before
    status, answer, seen = await post_and_read(
        routes_only,
        f"{RBAC}/proposals",
        {
            "baseCommitSha": base,
            "documents": [{"path": path, "text": before.replace(HR_BEFORE, HR_AFTER, 1)}],
            "commitMessage": "Grant need-to-know hr to Insider Risk (C14)",
        },
        latest_version(engine),
    )
    assert (status, value(answer, "outcome")) == (200, "committed"), answer
    assert seen == "3"
