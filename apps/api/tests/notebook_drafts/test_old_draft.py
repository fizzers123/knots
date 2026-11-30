"""FT-012: an editor draft opened before the move still submits after it. The draft's
worktree holds the flat layout of its head; the submit puts each change where git's exact
rename moved the file (and a new flat notebook into its kind's folder), so the commit is in
the moved layout and the sync registers its version. A real conflict stays one."""

from pathlib import Path

import httpx
import pytest
from notebooks.conftest import Caller, Repo
from notebooks.content import DET, INTAKE, detection_files, flat_layout, intake, notebook
from notebooks.helpers import registered, sync
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebook_drafts.git import ContentGit
from vibesoar_api.notebook_drafts.service import follow_moves
from vibesoar_api.notebooks import tiers
from vibesoar_connector_sdk.content.layout import file_of

from .drafts import (
    Json,
    blob,
    current,
    git,
    main_head,
    only_version,
    open_draft,
    reason,
    save,
    submit,
)

DOMAINS = frozenset({"privatbank.example"})
FLAT = f"{DET}/{INTAKE}.ipynb"
MOVED = f"{DET}/{file_of(INTAKE)}"


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    """The Detection folder as an installation from before FT-012 holds it: flat."""
    path = tmp_path / "repo"
    path.mkdir()
    found = Repo(path)
    found.git("init", "-q", "-b", "main")
    found.write_all(flat_layout(detection_files()))
    found.commit("capabilities: detection (before FT-012)")
    return found


async def _draft_then_move(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo, drafts_dir: Path
) -> tuple[Json, bytes, int]:
    [first] = registered(await sync(client), INTAKE)
    caller.use("admin1")
    view = await open_draft(client, INTAKE)
    changed = notebook(intake(), markdown="# Changed before the move\n")
    in_the_drafts_own_flat_layout = f"{INTAKE}.ipynb"
    save(drafts_dir, view, in_the_drafts_own_flat_layout, changed)
    shown = await current(client, INTAKE, "admin1")
    assert shown["changedPaths"] == [FLAT]
    moved = await tiers.move_tiers(session, ContentGit(repo.path, "main"), DOMAINS)
    assert moved.commit_sha == main_head(repo)
    return shown, changed, first


async def test_a_draft_opened_before_the_move_submits_into_the_moved_layout(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    drafts_dir: Path,
    legacy: list[str],
) -> None:
    shown, changed, first = await _draft_then_move(client, session, caller, repo, drafts_dir)
    response = await submit(client, INTAKE, shown)
    assert response.status_code == 200, response.text
    head = main_head(repo)
    assert blob(repo, head, MOVED) == changed
    listed = git(repo, "ls-tree", "-r", "--name-only", head, "--", f"{DET}/")
    assert FLAT not in listed.splitlines()
    assert git(repo, "log", "-1", "--format=%ae", head) == "admin1@privatbank.example"
    notebook_id, number, commit = only_version(response.json())
    assert (notebook_id, number, commit) == (f"detection/{INTAKE}", first + 1, head)


async def test_a_file_changed_on_both_sides_still_conflicts(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    drafts_dir: Path,
    legacy: list[str],
) -> None:
    shown, _, _ = await _draft_then_move(client, session, caller, repo, drafts_dir)
    repo.git("reset", "-q", "--hard")
    repo.write(MOVED, notebook(intake(), markdown="# Changed on main after the move\n"))
    repo.commit("the moved notebook changed on main")
    await sync(client)
    response = await submit(client, INTAKE, shown)
    assert response.status_code == 409, response.text
    assert reason(response) == "draft_conflict"


def test_changes_follow_the_renames_and_a_new_flat_notebook_its_kind() -> None:
    prefix = f"{DET}/"
    changes: dict[str, tuple[str, bytes] | None] = {
        FLAT: ("100644", b"changed"),
        f"{DET}/bronze-new-source.ipynb": ("100644", b"new"),
        f"{DET}/tests/test_gold.py": ("100644", b"test"),
        f"{DET}/decide-gone.ipynb": None,
    }
    found = follow_moves(changes, {FLAT: MOVED}, prefix, tiered=True)
    assert found == {
        MOVED: ("100644", b"changed"),
        f"{DET}/bronze/bronze-new-source.ipynb": ("100644", b"new"),
        f"{DET}/tests/test_gold.py": ("100644", b"test"),
        f"{DET}/decide/decide-gone.ipynb": None,
    }
    assert follow_moves(changes, {}, prefix, tiered=False) == changes
