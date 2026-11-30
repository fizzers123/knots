"""Opening, reopening, listing and discarding a draft: a git worktree of the capability
folder on ``draft/<user>/<capability>-<date>``; only who may author a notebook opens one,
auditors list drafts read only, every step one audit record."""

from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI
from notebooks.conftest import (
    NOW,
    Caller,
    Repo,
    outbox_count,
    outbox_since,
    records_and_notes,
)
from notebooks.content import DET, INTAKE, SILVER, detection_files
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.flows.settings import FlowApiSettings, get_flow_settings
from vibesoar_api.notebook_drafts.settings import NotebookDraftSettings, get_draft_settings
from vibesoar_connector_sdk.content.layout import file_of

from .drafts import (
    NOTEBOOK_PATH,
    branches,
    current,
    discard,
    entries,
    folder,
    listed,
    main_head,
    nb,
    open_draft,
    reason,
    save,
)

SOURCE = Path(__file__).resolve().parents[4]
BRANCH = f"draft/admin1/detection-{NOW.date().isoformat()}"
FILES = detection_files()


async def test_open_creates_a_worktree_of_the_capability_folder(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, drafts_dir: Path
) -> None:
    """Only the capability folder is checked out: nothing else of the repository."""
    before = await outbox_count(session)
    view = await open_draft(client, INTAKE)
    assert view["branch"] == BRANCH
    assert (view["state"], view["userId"], view["capability"]) == ("open", "admin1", "detection")
    assert view["headCommitSha"] == main_head(repo)
    assert view["changedPaths"] == []
    assert view["workspace"] == f"admin1/detection-{NOW.date().isoformat()}/{DET}"
    assert view["assistant"] == {
        "enabled": False,
        "offReason": "switched_off",
        "organisationRestricted": False,
    }
    edited = folder(drafts_dir, view)
    shown = {
        f"{DET}/{p.relative_to(edited).as_posix()}": p.read_bytes()
        for p in edited.rglob("*")
        if p.is_file()
    }
    assert shown == FILES
    root = edited.parents[1]
    assert sorted(p.name for p in root.iterdir() if p.name != ".git") == ["capabilities"]
    assert branches(repo) == [BRANCH]
    events = await outbox_since(session, before)
    assert [(e.event_type, e.aggregate_type, e.aggregate_id) for e in events] == [
        ("notebook.draft_opened", "notebook", f"detection/{INTAKE}")
    ]
    assert events[0].payload["reopened"] is False
    assert await records_and_notes(session, events) == [("notebook.draft_opened", 0, 1)]


async def test_reopen_returns_the_same_draft_with_its_saved_files(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, drafts_dir: Path
) -> None:
    view = await open_draft(client, INTAKE)
    save(drafts_dir, view, "notes.md", b"# notes\n")
    before = await outbox_count(session)
    any_notebook_of_the_capability = SILVER
    again = await open_draft(client, any_notebook_of_the_capability)
    assert (again["branch"], again["headCommitSha"]) == (view["branch"], view["headCommitSha"])
    assert again["changedPaths"] == [f"{DET}/notes.md"]
    assert again["contentSha256"] != view["contentSha256"]
    [event] = await outbox_since(session, before)
    assert (event.event_type, event.aggregate_id, event.payload["reopened"]) == (
        "notebook.draft_opened",
        f"detection/{SILVER}",
        True,
    )
    assert branches(repo) == [BRANCH]


async def test_a_lost_worktree_is_checked_out_again(
    client: httpx.AsyncClient, repo: Repo, drafts_dir: Path
) -> None:
    view = await open_draft(client, INTAKE)
    root = folder(drafts_dir, view).parents[1]
    for path in sorted(root.rglob("*"), reverse=True):
        if path.is_file() or path.is_symlink():
            path.unlink()
        else:
            path.rmdir()
    root.rmdir()
    [shown] = await listed(client, INTAKE)
    assert (shown["state"], shown["workspace"]) == ("open", None)
    again = await open_draft(client, INTAKE)
    assert again["branch"] == view["branch"]
    assert (folder(drafts_dir, again) / file_of(INTAKE)).read_bytes() == FILES[NOTEBOOK_PATH]


@pytest.mark.parametrize("person", ["pfrei", "aweber", "sbrunner", "approver2", "lmeier"])
async def test_only_who_may_author_a_notebook_opens_a_draft(
    client: httpx.AsyncClient,
    caller: Caller,
    session: AsyncSession,
    repo: Repo,
    drafts_dir: Path,
    person: str,
) -> None:
    caller.use(person)
    before = await outbox_count(session)
    response = await client.post(f"{nb(INTAKE)}/draft")
    assert (response.status_code, reason(response)) == (403, "no_rule")
    assert branches(repo) == []
    assert entries(drafts_dir) == []
    assert await outbox_count(session) == before


async def test_an_unknown_notebook_has_no_draft(client: httpx.AsyncClient, repo: Repo) -> None:
    response = await client.post(f"{nb('bronze-nothing')}/draft")
    assert response.status_code == 404
    assert branches(repo) == []


async def test_auditors_and_other_admins_list_drafts_read_only(
    client: httpx.AsyncClient, caller: Caller, drafts_dir: Path
) -> None:
    """The editor folder of someone else is never shown."""
    view = await open_draft(client, INTAKE)
    save(drafts_dir, view, file_of(INTAKE), b"{}")
    for person in ("aweber", "admin2", "pfrei"):
        caller.use(person)
        [shown] = await listed(client, INTAKE)
        assert shown["userId"] == "admin1"
        assert shown["changedPaths"] == [NOTEBOOK_PATH]
        assert shown["workspace"] is None
    caller.use("aweber")
    for path in ("/draft", "/draft/submit", "/draft/discard"):
        response = await client.post(f"{nb(INTAKE)}{path}", json={})
        assert response.status_code in (403, 422), path
        if response.status_code == 403:
            assert reason(response) == "no_rule"
    caller.use("lmeier")
    assert (await client.get(f"{nb(INTAKE)}/drafts")).status_code == 403
    caller.use("admin1")
    assert (await current(client, INTAKE, "admin1"))["workspace"] == view["workspace"]


async def test_another_admin_has_no_draft_to_submit_or_discard(
    client: httpx.AsyncClient, caller: Caller
) -> None:
    view = await open_draft(client, INTAKE)
    caller.use("admin2")
    body = {"headCommitSha": view["headCommitSha"], "contentSha256": view["contentSha256"]}
    assert (await client.post(f"{nb(INTAKE)}/draft/discard", json=body)).status_code == 404
    submit = {**body, "justification": "Someone else's draft, which must not work."}
    assert (await client.post(f"{nb(INTAKE)}/draft/submit", json=submit)).status_code == 404


async def test_discard_removes_the_worktree_and_the_branch(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, drafts_dir: Path
) -> None:
    """A discard with the view from before the save is stale. Nothing reaches the content
    branch."""
    view = await open_draft(client, INTAKE)
    save(drafts_dir, view, file_of(INTAKE), b"{}")
    stale = await discard(client, INTAKE, view)
    assert (stale.status_code, reason(stale)) == (409, "stale_draft")
    shown = await current(client, INTAKE, "admin1")
    head = main_head(repo)
    before = await outbox_count(session)
    response = await discard(client, INTAKE, shown)
    assert response.status_code == 200, response.text
    assert (response.json()["state"], response.json()["workspace"]) == ("discarded", None)
    assert branches(repo) == []
    assert not folder(drafts_dir, view).exists()
    assert main_head(repo) == head
    events = await outbox_since(session, before)
    assert [e.event_type for e in events] == ["notebook.draft_discarded"]
    assert events[0].payload["changedPaths"] == [NOTEBOOK_PATH]
    assert await records_and_notes(session, events) == [("notebook.draft_discarded", 0, 1)]
    assert await listed(client, INTAKE) == []
    fresh = await open_draft(client, INTAKE)
    assert fresh["changedPaths"] == []
    assert (folder(drafts_dir, fresh) / file_of(INTAKE)).read_bytes() == FILES[NOTEBOOK_PATH]


async def test_without_a_drafts_folder_the_routes_answer_503(
    client: httpx.AsyncClient, app: FastAPI, repo: Repo
) -> None:
    """The list still answers, so the notebook page still reads."""
    app.dependency_overrides[get_draft_settings] = lambda: NotebookDraftSettings(dir=None)
    response = await client.post(f"{nb(INTAKE)}/draft")
    assert (response.status_code, reason(response)) == (503, "drafts_unavailable")
    assert branches(repo) == []
    assert await listed(client, INTAKE) == []


async def test_the_knots_source_tree_is_never_a_content_repository(
    client: httpx.AsyncClient, app: FastAPI
) -> None:
    source = SOURCE
    app.dependency_overrides[get_flow_settings] = lambda: FlowApiSettings(repository=source)
    response = await client.post(f"{nb(INTAKE)}/draft")
    assert (response.status_code, reason(response)) == (503, "content_repository_refused")
    assert (await client.get(f"{nb(INTAKE)}/drafts")).status_code == 503


async def test_a_drafts_folder_inside_the_repository_is_refused(
    client: httpx.AsyncClient, app: FastAPI, repo: Repo
) -> None:
    inside = repo.path / "drafts"
    app.dependency_overrides[get_draft_settings] = lambda: NotebookDraftSettings(dir=inside)
    response = await client.post(f"{nb(INTAKE)}/draft")
    assert (response.status_code, reason(response)) == (503, "drafts_folder_refused")
