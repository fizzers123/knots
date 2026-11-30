"""NB-025: the notebook test job on the shipped ``capabilities/ticketing/`` at a commit, as
the deploy to TEST runs it for a KNOTS release. Tenable's ``scan`` query names the scan its
prerequisite action ``vuln.start_scan`` starts; the requests notebook does not declare the
action (the Act notebooks of NB-050 will), so the job borrows it from the shipped connector
definition (NB-020) — wherever the worker's process finds that definition."""

import shutil
from dataclasses import replace
from pathlib import Path
from secrets import token_hex
from typing import Final

import pytest
from sqlalchemy import select

from vibesoar_connector_sdk.content.compiler import canonical_json, sha256_hex
from vibesoar_contracts.connector_content import ConnectorRunStatus, ConnectorScenarioCheck
from vibesoar_db import models as db
from vibesoar_worker.connectors import replay
from vibesoar_worker.notebooks import jobs, requests
from vibesoar_worker.notebooks.folder import NotebookUnderTest, notebook_of, read_directory

from .conftest import FAST, ROOT, Repo, Sessions, table_counts
from .test_jobs import add_check_runs, add_connector_version, add_test_run, context

TICKETING: Final = ROOT / "capabilities" / "ticketing"
STEM: Final = "bronze-tenable-requests"


def _shipped(repo: Repo) -> tuple[NotebookUnderTest, str]:
    """Commit the shipped folder with a distinct message per test: the run database is
    shared, and a commit sha is unique."""
    target = repo.path / "capabilities" / "ticketing"
    shutil.copytree(TICKETING, target)
    repo.git("add", "-A")
    repo.git("commit", "-q", "-m", f"a KNOTS release {token_hex(4)}")
    return notebook_of(read_directory(target), STEM), repo.git("rev-parse", "HEAD")


async def _job(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> tuple[ConnectorRunStatus, tuple[str, ...]]:
    notebook, commit = _shipped(repo)
    assert replay.query_prerequisite("tenable", "scan") == "vuln.start_scan"
    compiled = notebook.compiled
    assert compiled is not None
    assert compiled.connector is not None
    assert "vuln.start_scan" not in compiled.connector.actions
    row = await add_connector_version(owner, notebook, commit)
    run_id = await add_test_run(owner, row)
    before = await table_counts(owner)
    [outcome] = await jobs.execute_test_runs(
        context(sessions, repo), notebook.notebook_id, [run_id]
    )
    assert await table_counts(owner) == before
    return outcome.status, outcome.failed_test_ids


async def test_the_shipped_tenable_requests_notebook_passes_its_test_job(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    status, failed = await _job(owner, sessions, repo)
    assert (status, failed) == (ConnectorRunStatus.PASSED, ())


async def test_it_passes_where_the_worker_is_installed_outside_the_repository(
    owner: Sessions,
    sessions: Sessions,
    repo: Repo,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The worker image installs the packages into ``/app/.venv`` and ships the definitions
    at ``VIBESOAR_CONNECTOR_BASELINE_DIR`` (``/app/connectors``): the job finds them there,
    not next to its own source file (NB-024's live check failed ``scan`` this way)."""
    shipped = tmp_path / "image" / "connectors"
    shutil.copytree(ROOT / "connectors" / "tenable", shipped / "tenable")
    monkeypatch.setenv("VIBESOAR_CONNECTOR_BASELINE_DIR", str(shipped))
    assert replay.shipped_definitions() == shipped
    status, failed = await _job(owner, sessions, repo)
    assert (status, failed) == (ConnectorRunStatus.PASSED, ())


async def test_without_a_shipped_definition_the_read_stays_unproven(
    owner: Sessions,
    sessions: Sessions,
    repo: Repo,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Nothing to borrow from: the scan's replay and pipeline fail by name (CN-022)."""
    monkeypatch.setenv("VIBESOAR_CONNECTOR_BASELINE_DIR", str(tmp_path / "nowhere"))
    status, failed = await _job(owner, sessions, repo)
    assert status is ConnectorRunStatus.FAILED
    assert set(failed) == {"replay:connector:query:scan", "pipeline:connector:query:scan"}


def test_the_check_jobs_carry_the_shipped_definition_that_lends_the_scan(repo: Repo) -> None:
    """The worker resolves the lending definition; the confined child reads no file."""
    notebook, _ = _shipped(repo)
    planned = requests.check_jobs(notebook)
    assert planned
    assert all(j.shipped_prerequisites and j.shipped_definition for j in planned)
    shipped = replay.shipped_prerequisite(requests.compiled_of(notebook), "scan")
    assert shipped is not None
    assert {j.shipped_definition_sha256 for j in planned} == {sha256_hex(canonical_json(shipped))}


async def test_the_checks_pass_in_a_confined_child(
    owner: Sessions, sessions: Sessions, repo: Repo
) -> None:
    """As the worker runs them (``in_child``: no ``VIBESOAR_*`` path, Landlock): read
    purity proves the scan read with the prerequisite the job carries (NB-024's slot 3 saw
    ``prerequisite: missing`` here)."""
    notebook, commit = _shipped(repo)
    row = await add_connector_version(owner, notebook, commit)
    run_ids = await add_check_runs(owner, row, notebook)
    ctx = replace(context(sessions, repo), connector=FAST.model_copy(update={"in_child": True}))
    statuses = await jobs.execute_scenario_runs(ctx, notebook.notebook_id, run_ids)
    assert statuses == [ConnectorRunStatus.PASSED] * len(run_ids)
    async with owner() as session:
        checks = {
            r.check
            for r in await session.scalars(
                select(db.ConnectorScenarioRun).where(db.ConnectorScenarioRun.id.in_(run_ids))
            )
        }
    assert ConnectorScenarioCheck.READ_PURITY in checks
