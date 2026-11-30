"""FT-012: an installation from before the move keeps syncing, ``vs-notebooks move-tiers``
moves it once (one commit of renames by KNOTS, one audit record, nothing on a second run,
refused while the sync is behind), the sync after it registers nothing and gives the flow
kinds' rows their new path, and from then on a flat notebook is refused."""

from pathlib import Path

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebook_drafts.git import ContentGit
from vibesoar_api.notebooks import cli, tiers
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_db import models as db

from .conftest import Caller, Repo, outbox_count, outbox_since
from .content import (
    DET,
    GOLD,
    INTAKE,
    ISOLATE,
    REQUESTS,
    SILVER,
    detection_files,
    flat_layout,
    intake,
    notebook,
)
from .helpers import detail, refusals, registered, sync

DOMAINS = frozenset({"privatbank.example"})
STEMS = (INTAKE, REQUESTS, ISOLATE, SILVER, GOLD)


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


def _git(repo: Repo) -> ContentGit:
    return ContentGit(repo.path, "main")


async def _flow(session: AsyncSession, stem: str) -> db.Flow:
    found = await session.scalar(select(db.Flow).where(db.Flow.notebook_stem == stem))
    assert found is not None
    return found


async def _moved(session: AsyncSession, before: int) -> list[db.OutboxEvent]:
    return [
        e
        for e in await outbox_since(session, before)
        if e.event_type == tiers.AUDIT_NOTEBOOK_LAYOUT_MOVED
    ]


async def test_the_move_keeps_every_version_and_happens_once(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    """The flat layout syncs until the move; after it the sync registers no new version,
    and the versions read at their commit before the move are unchanged."""
    first = await sync(client)
    assert first["refused"] == []
    for stem in STEMS:
        assert registered(first, stem) == [1], stem
    assert (await _flow(session, SILVER)).repository_path == f"{DET}/{SILVER}.ipynb"
    v1 = {stem: await detail(client, stem, 1) for stem in STEMS}

    before = await outbox_count(session)
    result = await tiers.move_tiers(session, _git(repo), DOMAINS)
    assert result.commit_sha is not None
    assert result.moves == {f"{DET}/{s}.ipynb": f"{DET}/{file_of(s)}" for s in STEMS}
    git = _git(repo)
    assert git.renames(result.head, result.commit_sha, "capabilities") == result.moves
    assert git.changed(result.head, result.commit_sha, "capabilities") == (
        set(result.moves) | set(result.moves.values())
    )
    assert repo.git("log", "-1", "--format=%ae|%ce|%s", result.commit_sha) == (
        f"knots@privatbank.example|knots@privatbank.example|{tiers.MOVE_SUBJECT}"
    )
    assert tiers.MOVE_TRAILER in repo.git("log", "-1", "--format=%b", result.commit_sha)
    [event] = await _moved(session, before)
    assert event.actor_id is None
    assert event.payload["commitSha"] == result.commit_sha
    assert event.payload["moved"] == len(STEMS)

    after = await sync(client)
    assert (after["registered"], after["refused"]) == ([], [])
    assert (await _flow(session, SILVER)).repository_path == f"{DET}/{file_of(SILVER)}"
    assert (await _flow(session, GOLD)).repository_path == f"{DET}/{file_of(GOLD)}"
    for stem in STEMS:
        shown = await detail(client, stem, 1)
        assert shown["notebookSha256"] == v1[stem]["notebookSha256"], stem
        assert shown["path"] == f"{DET}/{file_of(stem)}"

    again = await tiers.move_tiers(session, _git(repo), DOMAINS)
    assert (again.commit_sha, again.moves) == (None, {})
    assert len(await _moved(session, before)) == 1
    assert repo.git("rev-parse", "main") == result.commit_sha


async def test_after_the_move_a_flat_notebook_or_a_wrong_folder_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    await sync(client)
    await tiers.move_tiers(session, _git(repo), DOMAINS)
    await sync(client)
    follow_the_branch_the_move_moved = ("reset", "-q", "--hard")
    repo.git(*follow_the_branch_the_move_moved)
    changed = notebook(intake(), "import knots\n\n# back at the flat path\n")
    repo.write(f"{DET}/{INTAKE}.ipynb", changed)
    repo.write(f"{DET}/silver/{REQUESTS}.ipynb", changed)
    repo.commit("a flat notebook and one in another kind's folder")
    answer = await sync(client)
    assert answer["registered"] == []
    assert refusals(answer) == {
        (f"{DET}/{INTAKE}.ipynb", "folder_rules"),
        (f"{DET}/silver/{REQUESTS}.ipynb", "folder_rules"),
    }


async def test_the_move_waits_for_the_sync(
    client: httpx.AsyncClient, session: AsyncSession, caller: Caller, repo: Repo
) -> None:
    with pytest.raises(tiers.MoveRefusedError) as never_synced:
        await tiers.move_tiers(session, _git(repo), DOMAINS)
    assert never_synced.value.reason == "unsynced_commits"
    await sync(client)
    repo.write(f"{DET}/{INTAKE}.ipynb", notebook(intake(), "import knots\n\n# later\n"))
    head = repo.commit("a change the sync has not read")
    with pytest.raises(tiers.MoveRefusedError) as behind:
        await tiers.move_tiers(session, _git(repo), DOMAINS)
    assert behind.value.reason == "unsynced_commits"
    assert repo.git("rev-parse", "main") == head
    with pytest.raises(tiers.MoveRefusedError) as nobody:
        tiers.release_identity(frozenset())
    assert nobody.value.reason == "no_author_domain"


def test_the_command_is_named_in_the_cli() -> None:
    parser = cli._parser()
    args = parser.parse_args(["move-tiers", "--repository", "/content"])
    assert (args.command, str(args.repository)) == ("move-tiers", "/content")
