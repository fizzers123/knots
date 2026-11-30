"""What a submit refuses before anything is written to the content repository, and why
the worktree, which the editor controls, can never steer the API's git."""

import hashlib
import os
from pathlib import Path

import httpx
import pytest
from notebooks.conftest import NOW, Caller, Repo, outbox_count
from notebooks.content import DET, INTAKE, SILVER, intake, notebook, notebook_test
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebooks import sync as notebook_sync
from vibesoar_api.notebooks.storage import conflict
from vibesoar_connector_sdk.content.layout import file_of

from .drafts import (
    NOTEBOOK_PATH,
    bare_repository,
    blob,
    branches,
    current,
    discard,
    entries,
    folder,
    git,
    has_object,
    listed,
    main_head,
    open_draft,
    reason,
    relink,
    save,
    script,
    submit,
)


async def _refused(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, view: dict[str, object]
) -> httpx.Response:
    """Submit the current view; nothing may reach the content branch or the audit."""
    head, events = main_head(repo), await outbox_count(session)
    response = await submit(client, INTAKE, await current(client, INTAKE, "admin1"))
    assert response.status_code == 409, response.text
    assert main_head(repo) == head
    assert await outbox_count(session) == events
    assert branches(repo) == [view["branch"]]
    return response


async def test_a_stale_view_submits_nothing(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, drafts_dir: Path
) -> None:
    view = await open_draft(client, INTAKE)
    save(drafts_dir, view, file_of(INTAKE), notebook(intake(), markdown="# One\n"))
    shown = await current(client, INTAKE, "admin1")
    save(drafts_dir, view, file_of(INTAKE), notebook(intake(), markdown="# Two\n"))
    head = main_head(repo)
    for body in (shown, {**shown, "headCommitSha": "a" * 40}):
        response = await submit(client, INTAKE, body)
        assert (response.status_code, reason(response)) == (409, "stale_draft")
    assert main_head(repo) == head


async def test_nothing_changed_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, drafts_dir: Path
) -> None:
    """The editor's and Python's own files are not content."""
    view = await open_draft(client, INTAKE)
    save(drafts_dir, view, ".ipynb_checkpoints/x.ipynb", b"{}")
    save(drafts_dir, view, "tests/__pycache__/x.pyc", b"\x00")
    response = await _refused(client, session, repo, view)
    assert reason(response) == "draft_unchanged"


async def test_links_special_files_and_odd_names_are_refused(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, drafts_dir: Path, tmp_path: Path
) -> None:
    """The linked file never becomes an object."""
    secret = tmp_path / "outside.txt"
    secret.write_text("not for the content repository\n")
    view = await open_draft(client, INTAKE)
    edited = folder(drafts_dir, view)
    (edited / "linked.md").symlink_to(secret)
    (edited / "tests" / "linked").symlink_to(tmp_path, target_is_directory=True)
    os.mkfifo(edited / "pipe")
    save(drafts_dir, view, "Notes.md", b"upper case is no content path\n")
    response = await _refused(client, session, repo, view)
    assert reason(response) == "draft_invalid"
    assert response.json()["details"]["problems"] == {
        "draft_file_type": 3,
        "draft_path_invalid": 1,
    }
    assert not has_object(repo, _blob_id(b"not for the content repository\n"))


async def test_a_linked_capability_folder_is_never_followed(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, drafts_dir: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "capability.yaml").write_text("schemaVersion: 1\n")
    view = await open_draft(client, INTAKE)
    edited = folder(drafts_dir, view)
    for path in sorted(edited.rglob("*"), reverse=True):
        path.unlink() if path.is_file() else path.rmdir()
    edited.rmdir()
    edited.symlink_to(outside, target_is_directory=True)
    response = await _refused(client, session, repo, view)
    assert reason(response) == "draft_empty"


async def test_a_file_the_content_branch_changed_meanwhile_is_a_conflict(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, drafts_dir: Path
) -> None:
    view = await open_draft(client, INTAKE)
    repo.write(NOTEBOOK_PATH, notebook(intake(), markdown="# Pushed directly\n"))
    repo.commit("intake: pushed directly")
    save(drafts_dir, view, file_of(INTAKE), notebook(intake(), markdown="# In the draft\n"))
    response = await _refused(client, session, repo, view)
    assert reason(response) == "draft_conflict"
    assert response.json()["details"]["paths"] == [NOTEBOOK_PATH]


async def test_other_files_changed_meanwhile_are_kept(
    client: httpx.AsyncClient, caller: Caller, repo: Repo, drafts_dir: Path
) -> None:
    view = await open_draft(client, INTAKE)
    test_path = notebook_test(DET, SILVER)
    repo.write(test_path, b'"""Changed directly."""\n')
    pushed = repo.commit("silver: test")
    changed = notebook(intake(), markdown="# In the draft\n")
    save(drafts_dir, view, file_of(INTAKE), changed)
    response = await submit(client, INTAKE, await current(client, INTAKE, "admin1"))
    assert response.status_code == 200, response.text
    head = main_head(repo)
    assert response.json()["headCommitSha"] == head
    assert response.json()["changedPaths"] == [NOTEBOOK_PATH]
    assert git(repo, "rev-parse", f"{head}^") == pushed
    assert blob(repo, head, NOTEBOOK_PATH) == changed
    assert blob(repo, head, test_path) == b'"""Changed directly."""\n'


async def test_what_the_sync_would_refuse_never_reaches_the_content_branch(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, drafts_dir: Path
) -> None:
    view = await open_draft(client, INTAKE)
    (folder(drafts_dir, view) / "tests" / "test_bronze_defender_xdr.py").unlink()
    response = await _refused(client, session, repo, view)
    assert reason(response) == "draft_refused"
    assert response.json()["details"]["refused"] == [
        {
            "path": f"{DET}/tests/test_bronze_defender_xdr.py",
            "reason": "folder_rules",
            "requestNames": [],
        }
    ]


async def test_a_refusal_of_the_sync_puts_both_branches_back(
    client: httpx.AsyncClient,
    session: AsyncSession,
    repo: Repo,
    drafts_dir: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    view = await open_draft(client, INTAKE)
    save(drafts_dir, view, file_of(INTAKE), notebook(intake(), markdown="# Changed\n"))
    head, events = main_head(repo), await outbox_count(session)

    async def refusing(*_: object) -> None:
        raise conflict("A second flow for the slot", "source_flow_exists")

    monkeypatch.setattr(notebook_sync, "sync", refusing)
    response = await submit(client, INTAKE, await current(client, INTAKE, "admin1"))
    assert (response.status_code, reason(response)) == (409, "source_flow_exists")
    assert main_head(repo) == head
    assert branches(repo) == [view["branch"]]
    shown = await current(client, INTAKE, "admin1")
    assert (shown["state"], shown["headCommitSha"], shown["changedPaths"]) == (
        "open",
        head,
        [NOTEBOOK_PATH],
    )
    assert await outbox_count(session) == events


async def test_a_tampered_git_file_in_the_worktree_never_runs_anything(
    client: httpx.AsyncClient, caller: Caller, repo: Repo, drafts_dir: Path, tmp_path: Path
) -> None:
    """The editor could point the worktree's ``.git`` at a repository of its own whose
    config runs a command. The API never lets git discover a repository from the
    worktree, so nothing runs and the submit and discard still work."""
    marker = tmp_path / "ran"
    evil = tmp_path / "evil.git"
    hook = tmp_path / "hook.sh"
    script(hook, f"touch {marker}")
    bare_repository(evil, f"[core]\n\tfsmonitor = {hook}\n\thooksPath = {tmp_path}\n")
    view = await open_draft(client, INTAKE)
    root = folder(drafts_dir, view).parents[1]
    (root / ".git").write_text(f"gitdir: {evil}\n")
    save(drafts_dir, view, file_of(INTAKE), notebook(intake(), markdown="# Changed\n"))
    await listed(client, INTAKE)
    response = await submit(client, INTAKE, await current(client, INTAKE, "admin1"))
    assert response.status_code == 200, response.text
    assert not marker.exists()
    again = await client.post(f"/capabilities/detection/notebooks/{SILVER}/draft")
    assert (again.status_code, reason(again)) == (409, "draft_submitted")
    assert not marker.exists()


async def test_a_tampered_git_file_before_a_discard(
    client: httpx.AsyncClient, repo: Repo, drafts_dir: Path, tmp_path: Path
) -> None:
    marker = tmp_path / "ran"
    evil = tmp_path / "evil.git"
    bare_repository(evil, f"[core]\n\tfsmonitor = touch {marker}\n")
    view = await open_draft(client, INTAKE)
    root = folder(drafts_dir, view).parents[1]
    (root / ".git").write_text(f"gitdir: {evil}\n")
    response = await discard(client, INTAKE, await current(client, INTAKE, "admin1"))
    assert response.status_code == 200, response.text
    assert not marker.exists()
    assert branches(repo) == []
    assert not root.exists()


def _blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\x00" % len(data) + data, usedforsecurity=False).hexdigest()


async def test_a_linked_person_folder_is_never_read_or_removed_through(
    client: httpx.AsyncClient, session: AsyncSession, repo: Repo, drafts_dir: Path, tmp_path: Path
) -> None:
    """The editor owns ``<drafts>/<user>``: swapped for a link to a folder elsewhere (here
    a copy of the draft with a change), the API reads nothing through it, and a discard
    removes the link, never what it points to."""
    view = await open_draft(client, INTAKE)
    save(drafts_dir, view, file_of(INTAKE), notebook(intake(), markdown="# Elsewhere\n"))
    elsewhere = tmp_path / "elsewhere"
    relink(drafts_dir / "admin1", elsewhere)
    response = await _refused(client, session, repo, view)
    assert reason(response) == "draft_empty"
    discarded = await discard(client, INTAKE, await current(client, INTAKE, "admin1"))
    assert discarded.status_code == 200, discarded.text
    assert entries(drafts_dir) == []
    assert entries(elsewhere) == [f"detection-{NOW.date().isoformat()}"]
