"""The shipped notebooks on first start (``baseline.ensure_baseline``, as CN-020's): on a
fresh database the request notebooks become version 1 in PROD, activated by KNOTS; on a
database with PROD connector versions they are proposed (``notebook.upgrade_proposed``)
and reach PROD through the gate. An empty set activates nothing."""

import shutil
from datetime import timedelta
from pathlib import Path

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebooks.baseline import ensure_baseline
from vibesoar_connector_sdk.content.layout import file_of

from .conftest import NOW, Caller, Repo, outbox_count, outbox_since, records_and_notes
from .content import INTAKE, ISOLATE, REQUESTS, SILVER, detection_files, intake, notebook
from .helpers import nb, registered, sync

ACTIVATED = sorted(f"detection/{s}" for s in (INTAKE, REQUESTS, ISOLATE))


def _ship(baseline_dir: Path, files: dict[str, bytes] | None = None) -> None:
    for path, data in (files or detection_files()).items():
        target = baseline_dir / path.removeprefix("capabilities/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


async def test_an_empty_or_missing_release_activates_nothing(
    session: AsyncSession, baseline_dir: Path, tmp_path: Path
) -> None:
    before = await outbox_count(session)
    assert (await ensure_baseline(session, NOW, baseline_dir)).activated == []
    missing = await ensure_baseline(session, NOW, tmp_path / "nowhere")
    assert (missing.activated, missing.proposed) == ([], [])
    assert await outbox_count(session) == before


async def test_a_fresh_database_activates_the_shipped_request_notebooks(
    client: httpx.AsyncClient,
    session: AsyncSession,
    caller: Caller,
    repo: Repo,
    baseline_dir: Path,
) -> None:
    """A flow kind has no baseline: it continues its flow's versions. The demo reset commits
    the same folder, which syncs as the baseline, not as a new version."""
    _ship(baseline_dir)
    before = await outbox_count(session)
    done = await ensure_baseline(session, NOW - timedelta(days=1), baseline_dir)
    assert sorted(done.activated) == ACTIVATED
    assert done.proposed == []
    events = await outbox_since(session, before)
    assert (
        sorted(e for e, _, _ in await records_and_notes(session, events))
        == ["notebook.baseline_activated"] * 3
    )
    assert all(e.actor_id is None for e in events)
    found = (await client.get(nb(INTAKE))).json()
    [version] = found["versions"]
    assert (version["origin"], version["status"], version["author"]) == (
        "baseline",
        "in_prod",
        "knots",
    )
    assert found["prodVersion"] == 1
    assert (await client.get(nb(SILVER))).status_code == 404
    again = await ensure_baseline(session, NOW, baseline_dir)
    assert again.activated == []
    answer = await sync(client)
    assert registered(answer, INTAKE) == []
    assert registered(answer, SILVER) == [1]


async def test_with_connector_versions_in_prod_the_notebooks_are_proposed(
    session: AsyncSession, baseline_dir: Path, legacy: list[str]
) -> None:
    _ship(baseline_dir)
    before = await outbox_count(session)
    done = await ensure_baseline(session, NOW, baseline_dir)
    assert done.activated == []
    assert sorted(done.proposed) == ACTIVATED
    [event] = await outbox_since(session, before)
    assert event.event_type == "notebook.upgrade_proposed"
    proposed = event.payload["proposed"]
    assert isinstance(proposed, list)
    assert len(proposed) == 3
    count_after_the_proposal = await outbox_count(session)
    await ensure_baseline(session, NOW, baseline_dir)
    assert await outbox_count(session) == count_after_the_proposal


async def test_a_refused_notebook_is_never_activated(
    session: AsyncSession, baseline_dir: Path
) -> None:
    files = detection_files()
    files[f"capabilities/detection/{file_of(INTAKE)}"] = notebook(
        intake(), "import knots\n\nname = 'x'\nknots.fetch(name)\n"
    )
    _ship(baseline_dir, files)
    done = await ensure_baseline(session, NOW, baseline_dir)
    assert f"detection/{INTAKE}" not in done.activated
    assert f"detection/{REQUESTS}" in done.activated


async def test_a_baseline_version_is_read_from_its_shipped_files(
    client: httpx.AsyncClient, session: AsyncSession, baseline_dir: Path
) -> None:
    """NB-070: the notebook page shows a baseline version's requests, cells and test, read
    from the shipped folder it was activated from, only while the bytes are its own."""
    _ship(baseline_dir)
    await ensure_baseline(session, NOW - timedelta(days=1), baseline_dir)
    response = await client.get(f"{nb(INTAKE)}/versions/1")
    assert response.status_code == 200, response.text
    found = response.json()
    assert found["version"]["origin"] == "baseline"
    assert found["meta"]["kind"] == "bronze_intake"
    assert sorted(found["meta"]["requests"]) == ["alerts_v2", "health"]
    assert found["notebook"]["cells"]
    assert found["testSource"] != ""
    assert found["notebook"]["notebookSha256"] == found["version"]["notebookSha256"]


async def test_a_changed_shipped_file_is_never_served_for_the_baseline_version(
    client: httpx.AsyncClient, session: AsyncSession, baseline_dir: Path
) -> None:
    _ship(baseline_dir)
    await ensure_baseline(session, NOW - timedelta(days=1), baseline_dir)
    changed = notebook(intake(), markdown="# Someone else's bytes\n")
    (baseline_dir / "detection" / file_of(INTAKE)).write_bytes(changed)
    response = await client.get(f"{nb(INTAKE)}/versions/1")
    assert response.status_code == 409, response.text
    assert response.json()["details"]["reason"] == "hash_mismatch"
    assert "Someone else" not in response.text


async def test_without_the_shipped_folder_the_baseline_version_is_refused(
    client: httpx.AsyncClient, session: AsyncSession, baseline_dir: Path
) -> None:
    _ship(baseline_dir)
    await ensure_baseline(session, NOW - timedelta(days=1), baseline_dir)
    shutil.rmtree(baseline_dir / "detection")
    response = await client.get(f"{nb(INTAKE)}/versions/1")
    assert response.status_code == 409, response.text
    assert response.json()["details"]["reason"] == "repository_unavailable"
