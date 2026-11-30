"""AN-087 (NFR-12): a shipped file this process may not read degrades only its own notebook.
On knots-test ``GET .../notebooks/bronze-defender-xdr/versions/1`` answered 500 because a
sibling notebook was 0600 for another uid; here the test's own uid loses read access (mode
0200), the same ``PermissionError``. Another notebook's file never fails a request; the
notebook's own file answers 409 ``content_unreadable`` with its path."""

import os
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from vibesoar_api.notebooks.baseline import check_prod, ensure_baseline, shipped
from vibesoar_connector_sdk.content.capability import MANIFEST_FILE, notebook_test_file
from vibesoar_connector_sdk.content.layout import file_of
from vibesoar_contracts.enums import Capability

from .conftest import NOW
from .content import INTAKE, REQUESTS, SILVER, detection_files
from .helpers import nb

pytestmark = pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file whatever its mode")

UNREADABLE = 0o200


def _ship(baseline_dir: Path) -> None:
    for path, data in detection_files().items():
        target = baseline_dir / path.removeprefix("capabilities/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def _content_path(relative: str) -> str:
    return f"capabilities/detection/{relative}"


async def _activated(session: AsyncSession, baseline_dir: Path) -> None:
    _ship(baseline_dir)
    done = await ensure_baseline(session, NOW - timedelta(days=1), baseline_dir)
    assert {f"detection/{INTAKE}", f"detection/{REQUESTS}"} <= set(done.activated)


async def test_an_unreadable_sibling_never_fails_another_notebooks_version(
    client: httpx.AsyncClient, session: AsyncSession, baseline_dir: Path
) -> None:
    await _activated(session, baseline_dir)
    (baseline_dir / "detection" / file_of(SILVER)).chmod(UNREADABLE)
    response = await client.get(f"{nb(INTAKE)}/versions/1")
    assert response.status_code == 200, response.text
    assert response.json()["version"]["origin"] == "baseline"


async def test_an_unreadable_notebook_answers_content_unreadable_and_the_others_still_read(
    client: httpx.AsyncClient, session: AsyncSession, baseline_dir: Path
) -> None:
    await _activated(session, baseline_dir)
    (baseline_dir / "detection" / file_of(REQUESTS)).chmod(UNREADABLE)
    refused = await client.get(f"{nb(REQUESTS)}/versions/1")
    assert refused.status_code == 409, refused.text
    body = refused.json()
    assert body["code"] == "conflict"
    assert body["details"] == {
        "reason": "content_unreadable",
        "path": _content_path(file_of(REQUESTS)),
    }
    assert "cells" not in refused.text
    answered = await client.get(f"{nb(INTAKE)}/versions/1")
    assert answered.status_code == 200, answered.text


async def test_an_unreadable_test_of_the_notebook_answers_content_unreadable(
    client: httpx.AsyncClient, session: AsyncSession, baseline_dir: Path
) -> None:
    await _activated(session, baseline_dir)
    (baseline_dir / "detection" / notebook_test_file(INTAKE)).chmod(UNREADABLE)
    refused = await client.get(f"{nb(INTAKE)}/versions/1")
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"]["path"] == _content_path(notebook_test_file(INTAKE))
    assert (await client.get(f"{nb(REQUESTS)}/versions/1")).status_code == 200


async def test_an_unreadable_manifest_answers_content_unreadable_for_the_folder(
    client: httpx.AsyncClient, session: AsyncSession, baseline_dir: Path
) -> None:
    await _activated(session, baseline_dir)
    (baseline_dir / "detection" / MANIFEST_FILE).chmod(UNREADABLE)
    refused = await client.get(f"{nb(INTAKE)}/versions/1")
    assert refused.status_code == 409, refused.text
    assert refused.json()["details"] == {
        "reason": "content_unreadable",
        "path": _content_path(MANIFEST_FILE),
    }


def test_the_shipped_snapshot_lists_the_unreadable_file_and_keeps_the_others(
    baseline_dir: Path,
) -> None:
    _ship(baseline_dir)
    (baseline_dir / "detection" / file_of(SILVER)).chmod(UNREADABLE)
    snapshot = shipped(baseline_dir)
    assert snapshot is not None
    assert [u.path for u in snapshot.unavailable] == [_content_path(file_of(SILVER))]
    assert [u.reason.value for u in snapshot.unavailable] == ["content_unreadable"]
    assert snapshot.notebook(Capability.DETECTION, SILVER) is None
    assert snapshot.notebook(Capability.DETECTION, INTAKE) is not None


async def test_a_fresh_database_activates_the_readable_notebooks_only(
    session: AsyncSession, baseline_dir: Path
) -> None:
    _ship(baseline_dir)
    (baseline_dir / "detection" / file_of(REQUESTS)).chmod(UNREADABLE)
    done = await ensure_baseline(session, NOW, baseline_dir)
    assert f"detection/{INTAKE}" in done.activated
    assert f"detection/{REQUESTS}" not in done.activated


async def test_the_check_names_the_unreadable_file_and_fails(
    session: AsyncSession, baseline_dir: Path
) -> None:
    await _activated(session, baseline_dir)
    (baseline_dir / "detection" / file_of(REQUESTS)).chmod(UNREADABLE)
    report = await check_prod(session, None, baseline_dir)
    assert not report.passed
    path = _content_path(file_of(REQUESTS))
    assert {
        "check": f"{path}:readable",
        "passed": False,
        "reason": "content_unreadable",
        "path": path,
    } in (report.lines)
    recompile = {
        line["check"]: line for line in report.lines if str(line["check"]).endswith(":recompile")
    }
    assert recompile[f"detection/{REQUESTS}:recompile"]["reason"] == "content_unreadable"
    assert recompile[f"detection/{INTAKE}:recompile"]["passed"] is True
