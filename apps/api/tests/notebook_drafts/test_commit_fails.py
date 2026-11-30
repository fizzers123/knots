"""FT-002: a draft step whose database commit fails leaves git as it was.

Every step changes git before its commit (the submit's sync reads the content branch; a
branch created or removed is the step), so each step puts its ref changes back when the
commit fails, and removes the worktree folder, the one change it cannot undo, only after
the commit. Each test makes the commit of one request fail (``AsyncSession.commit``
raises, so the request's transaction rolls back), then checks git, the worktree and the
outbox, and that the same step then succeeds. Before FT-002 the route committed after
the service had moved the content branch, removed the worktree or deleted the branch.
"""

from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from notebooks.conftest import NOW, Caller, Repo, outbox_count
from notebooks.content import INTAKE, intake, notebook
from notebooks.helpers import detail, pass_tests
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebook_drafts import workspace
from vibesoar_api.notebook_drafts.settings import NotebookDraftSettings, get_draft_settings
from vibesoar_connector_sdk.content.layout import file_of

from .drafts import (
    NOTEBOOK_PATH,
    Json,
    branches,
    current,
    discard,
    folder,
    git,
    main_head,
    nb,
    only_version,
    open_draft,
    save,
    submit,
)

CHANGED = notebook(intake(), markdown="# Narrower paging\n")
WORKTREE = f"detection-{NOW.date().isoformat()}"


class CommitFailedError(RuntimeError):
    """The database refused the commit (a lost connection, a deferred constraint)."""


async def _refused_commit(self: AsyncSession) -> None:
    raise CommitFailedError("the commit failed")


@contextmanager
def failing_commit(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    with monkeypatch.context() as patched:
        patched.setattr(AsyncSession, "commit", _refused_commit)
        yield


@pytest.fixture
async def lenient(app: FastAPI, drafts_dir: Path) -> AsyncIterator[httpx.AsyncClient]:
    """The same app, answering a failed request with the server's 500 instead of raising."""
    app.dependency_overrides[get_draft_settings] = lambda: NotebookDraftSettings(dir=drafts_dir)
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test/api/v1") as http:
        yield http


async def _saved(client: httpx.AsyncClient, drafts_dir: Path) -> tuple[Json, Json]:
    """admin1's open draft with the intake notebook changed and saved, as the page reads
    it back: the view when opened and the view after the save."""
    view = await open_draft(client, INTAKE)
    save(drafts_dir, view, file_of(INTAKE), CHANGED)
    return view, await current(client, INTAKE, "admin1")


def _state(view: Json) -> tuple[object, ...]:
    return (view["state"], view["headCommitSha"], view["contentSha256"], view["changedPaths"])


async def test_a_failed_commit_of_the_open_leaves_no_draft(
    client: httpx.AsyncClient,
    lenient: httpx.AsyncClient,
    session: AsyncSession,
    repo: Repo,
    drafts_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events = await outbox_count(session)
    with failing_commit(monkeypatch):
        response = await lenient.post(f"{nb(INTAKE)}/draft")
    assert response.status_code == 500, response.text
    assert branches(repo) == []
    assert not (drafts_dir / "admin1" / WORKTREE).exists()
    assert await outbox_count(session) == events
    view = await open_draft(client, INTAKE)
    assert (view["state"], view["changedPaths"]) == ("open", [])
    assert branches(repo) == [view["branch"]]


async def test_a_failed_commit_of_the_submit_leaves_git_as_it_was(
    client: httpx.AsyncClient,
    lenient: httpx.AsyncClient,
    session: AsyncSession,
    repo: Repo,
    drafts_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No commit reaches the content branch without its versions."""
    view, shown = await _saved(client, drafts_dir)
    head, events = main_head(repo), await outbox_count(session)
    with failing_commit(monkeypatch):
        response = await submit(lenient, INTAKE, shown)
    assert response.status_code == 500, response.text
    assert main_head(repo) == head
    assert git(repo, "rev-parse", f"refs/heads/{view['branch']}") == view["headCommitSha"]
    assert (folder(drafts_dir, view) / file_of(INTAKE)).read_bytes() == CHANGED
    assert await outbox_count(session) == events
    again = await current(client, INTAKE, "admin1")
    assert _state(again) == _state(shown)
    assert again["changedPaths"] == [NOTEBOOK_PATH]
    submitted = await submit(client, INTAKE, again)
    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["state"] == "submitted"
    assert main_head(repo) != head


async def test_a_failed_commit_of_the_deploy_keeps_the_submitted_draft(
    client: httpx.AsyncClient,
    lenient: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    drafts_dir: Path,
    legacy: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The draft branch is back, and the version is not deployed."""
    view, shown = await _saved(client, drafts_dir)
    first = await submit(client, INTAKE, shown)
    assert first.status_code == 200, first.text
    submitted: Json = first.json()
    _, number, _ = only_version(submitted)
    await pass_tests(session, INTAKE, number, caller.now)
    events = await outbox_count(session)
    with failing_commit(monkeypatch):
        response = await submit(lenient, INTAKE, submitted)
    assert response.status_code == 500, response.text
    assert branches(repo) == [view["branch"]]
    assert (await detail(client, INTAKE, number))["status"] == "validated"
    assert await outbox_count(session) == events
    again = await current(client, INTAKE, "admin1")
    assert _state(again) == _state(submitted)
    deployed = await submit(client, INTAKE, again)
    assert deployed.status_code == 200, deployed.text
    assert deployed.json()["state"] == "in_test"
    assert branches(repo) == []


async def test_a_failed_commit_of_the_discard_keeps_the_draft_and_its_files(
    client: httpx.AsyncClient,
    lenient: httpx.AsyncClient,
    session: AsyncSession,
    repo: Repo,
    drafts_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    view, shown = await _saved(client, drafts_dir)
    head, events = main_head(repo), await outbox_count(session)
    with failing_commit(monkeypatch):
        response = await discard(lenient, INTAKE, shown)
    assert response.status_code == 500, response.text
    assert branches(repo) == [view["branch"]]
    assert (folder(drafts_dir, view) / file_of(INTAKE)).read_bytes() == CHANGED
    assert await outbox_count(session) == events
    again = await current(client, INTAKE, "admin1")
    assert _state(again) == _state(shown)
    discarded = await discard(client, INTAKE, again)
    assert discarded.status_code == 200, discarded.text
    assert branches(repo) == []
    assert not folder(drafts_dir, view).exists()
    assert main_head(repo) == head


async def test_a_folder_that_cannot_be_removed_after_the_submit_changes_no_state(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    drafts_dir: Path,
    legacy: list[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The folder goes after the commit; if it cannot, the draft still reads as submitted
    (its worktree is no longer registered) and its second submit deploys it.

    The saved file is kept."""
    view, shown = await _saved(client, drafts_dir)

    def refusing(drafts: Path, workspace_folder: Path) -> None:
        raise PermissionError("the editor's files")

    with monkeypatch.context() as patched:
        patched.setattr(workspace, "remove", refusing)
        response = await submit(client, INTAKE, shown)
    assert response.status_code == 200, response.text
    submitted: Json = response.json()
    assert submitted["state"] == "submitted"
    assert (folder(drafts_dir, view) / file_of(INTAKE)).read_bytes() == CHANGED
    again = await current(client, INTAKE, "admin1")
    assert _state(again) == _state(submitted)
    _, number, _ = only_version(submitted)
    await pass_tests(session, INTAKE, number, caller.now)
    deployed = await submit(client, INTAKE, again)
    assert deployed.status_code == 200, deployed.text
    assert deployed.json()["state"] == "in_test"
