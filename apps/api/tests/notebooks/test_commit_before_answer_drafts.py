"""BD-015: the draft routes the edit page refetches after are committed before the answer
leaves, as the notebook life cycle (BD-011, BD-012).

The edit page (``apps/web/src/capabilities/drafts.ts``) refreshes every capability query
after it opens, submits or discards a draft. A draft itself is git state, visible at once;
what the database holds is the step's audit event, the versions the submit's sync
registers and, on the second submit, the deploy to TEST. Each test drives a fresh copy of
the database to the step before the route, then reads the change on a second connection
while the route's answer is being sent (``committing.post_and_read``).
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

from vibesoar_api.connector_content.activation import ensure_baseline
from vibesoar_api.connector_content.settings import (
    ConnectorContentSettings,
    get_connector_settings,
)
from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.kernel import db as kernel_db
from vibesoar_api.kernel.errors import install_error_handlers
from vibesoar_api.kernel.principal import get_principal
from vibesoar_api.notebook_drafts import routes as draft_routes
from vibesoar_api.notebook_drafts.settings import NotebookDraftSettings, get_draft_settings
from vibesoar_api.notebooks import routes as notebook_routes
from vibesoar_api.notebooks.settings import NotebookSettings, get_notebook_settings
from vibesoar_api.tickets.deps import get_now
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.notebooks import (
    AUDIT_NOTEBOOK_DRAFT_DISCARDED,
    AUDIT_NOTEBOOK_DRAFT_OPENED,
)
from vibesoar_db import models as db
from vibesoar_db.settings import sqlalchemy_url

from .committing import Read, as_dict, as_list, autocommit_session, cloned_database, post_and_read
from .conftest import JUSTIFICATION, NOW, Caller, Repo, scratch_database, seed
from .content import INTAKE, intake, notebook
from .helpers import nb, pass_tests, sync
from .test_commit_before_answer_notebooks import latest_of, status_of

Json = dict[str, object]


@pytest.fixture(scope="module")
def template_url() -> Iterator[str]:
    yield from scratch_database("bd015dr")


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
    """The production session dependency on a fresh copy of BD-012's notebook world: the
    people and Defender XDR and Defender for Endpoint v1 in PROD."""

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
def drafts_dir(tmp_path: Path) -> Path:
    path = tmp_path / "drafts"
    path.mkdir()
    return path


@pytest.fixture
def routes_only(
    engine: AsyncEngine,
    caller: Caller,
    repo: Repo,
    canaries: Path,
    baseline_dir: Path,
    drafts_dir: Path,
    content_settings: ConnectorContentSettings,
) -> FastAPI:
    application = FastAPI()
    install_error_handlers(application)
    application.include_router(notebook_routes.router)
    application.include_router(draft_routes.router)
    application.dependency_overrides[get_principal] = lambda: caller.principal
    application.dependency_overrides[get_now] = lambda: caller.now
    application.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(
        repository=repo.path, canary_definitions=canaries
    )
    application.dependency_overrides[get_connector_settings] = lambda: content_settings
    application.dependency_overrides[get_notebook_settings] = lambda: NotebookSettings(
        baseline_dir=baseline_dir
    )
    application.dependency_overrides[get_draft_settings] = lambda: NotebookDraftSettings(
        dir=drafts_dir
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


def events_of(engine: AsyncEngine, event_type: str) -> Read:
    """How many outbox events of ``event_type`` there are: read as ``app_rw`` in system
    scope, as KNOTS' own writers do (events without a ticket are visible only there), on a
    new connection each time (the engine has no pool)."""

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


async def opened(client: httpx.AsyncClient) -> Json:
    response = await client.post(f"{nb(INTAKE)}/draft")
    assert response.status_code == 200, response.text
    return as_dict(response.json())


def view_body(view: Json) -> Json:
    return {"headCommitSha": view["headCommitSha"], "contentSha256": view["contentSha256"]}


def submit_body(view: Json) -> Json:
    return {**view_body(view), "justification": JUSTIFICATION, "note": "draft change"}


async def saved(client: httpx.AsyncClient, drafts_dir: Path) -> Json:
    """An open draft of admin1 with a changed intake notebook saved in the editor, as the
    page reads it back."""
    caller_view = await opened(client)
    workspace = caller_view["workspace"]
    assert isinstance(workspace, str)
    target = drafts_dir / workspace / file_of(INTAKE)
    target.write_bytes(notebook(intake(), markdown="# Narrower paging\n"))
    listed = await client.get(f"{nb(INTAKE)}/drafts")
    assert listed.status_code == 200, listed.text
    [mine] = [d for d in as_list(listed.json()) if as_dict(d)["userId"] == "admin1"]
    return as_dict(mine)


def only_version(view: Json) -> int:
    [ref] = as_list(view["versions"])
    number = as_dict(ref)["version"]
    assert isinstance(number, int)
    return number


async def test_the_draft_open_is_read_back_at_once(
    routes_only: FastAPI, engine: AsyncEngine, caller: Caller
) -> None:
    caller.use("admin1")
    status, answer, seen = await post_and_read(
        routes_only, f"{nb(INTAKE)}/draft", {}, events_of(engine, AUDIT_NOTEBOOK_DRAFT_OPENED)
    )
    assert (status, as_dict(answer)["state"]) == (200, "open"), answer
    assert seen == "1"


async def test_the_draft_submit_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    engine: AsyncEngine,
    caller: Caller,
    drafts_dir: Path,
) -> None:
    caller.use("admin1")
    await sync(client)
    view = await saved(client, drafts_dir)
    status, answer, seen = await post_and_read(
        routes_only, f"{nb(INTAKE)}/draft/submit", submit_body(view), latest_of(engine, INTAKE)
    )
    assert (status, as_dict(answer)["state"]) == (200, "submitted"), answer
    assert seen == str(only_version(as_dict(answer)))


async def test_the_draft_deploy_is_read_back_at_once(
    routes_only: FastAPI,
    client: httpx.AsyncClient,
    worker: AsyncSession,
    engine: AsyncEngine,
    caller: Caller,
    drafts_dir: Path,
) -> None:
    """The second submit of the same route: the submitted draft's version to TEST."""
    caller.use("admin1")
    await sync(client)
    view = await saved(client, drafts_dir)
    first = await client.post(f"{nb(INTAKE)}/draft/submit", json=submit_body(view))
    assert first.status_code == 200, first.text
    submitted = as_dict(first.json())
    number = only_version(submitted)
    await pass_tests(worker, INTAKE, number, caller.now)
    status, answer, seen = await post_and_read(
        routes_only,
        f"{nb(INTAKE)}/draft/submit",
        submit_body(submitted),
        status_of(engine, INTAKE, number),
    )
    assert (status, as_dict(answer)["state"]) == (200, "in_test"), answer
    assert seen == "in_test"


async def test_the_draft_discard_is_read_back_at_once(
    routes_only: FastAPI, client: httpx.AsyncClient, engine: AsyncEngine, caller: Caller
) -> None:
    caller.use("admin1")
    view = await opened(client)
    status, answer, seen = await post_and_read(
        routes_only,
        f"{nb(INTAKE)}/draft/discard",
        view_body(view),
        events_of(engine, AUDIT_NOTEBOOK_DRAFT_DISCARDED),
    )
    assert (status, as_dict(answer)["state"]) == (200, "discarded"), answer
    assert seen == "1"
