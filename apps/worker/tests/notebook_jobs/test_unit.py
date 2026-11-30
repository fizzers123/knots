"""NB-016 acceptance: a notebook's test runs in the sandbox with line coverage of every code
cell; below 100 % (``# pragma: no cover`` is not honoured), a failing test, a lint problem
or a missing test each fail the ``unit_test`` check by name."""

from collections.abc import Mapping

import pytest

from vibesoar_connector_sdk.content.layout import flat_test_copy
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.notebooks import checks, sandbox, unit
from vibesoar_worker.notebooks.checks import CheckSettings
from vibesoar_worker.notebooks.sandbox import SandboxRun

from .conftest import INTAKE, INTAKE_CODE, INTAKE_TEST, INVENTORY_TEST, Folder

SANDBOX = SandboxSettings()


def intake(folder: Folder, test: bytes | None, code: str = INTAKE_CODE) -> Folder:
    metas = folder.source("defender-xdr")
    folder.notebook(INTAKE, metas[INTAKE], code, test)
    return folder


async def test_a_test_at_full_coverage_passes(folder: Folder) -> None:
    notebook = intake(folder, INTAKE_TEST + INVENTORY_TEST).under_test(INTAKE)
    report = await unit.run_unit_test(notebook, SANDBOX)
    assert report.sufficient, report.summary
    assert (report.tests_run, report.tests_failed, report.coverage_percent) == (3, 0, 100.0)
    assert unit.unit_failures(report) == []


async def test_the_test_runs_in_the_flat_copy(
    folder: Folder, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FT-012: the folder holds ``bronze/<stem>.ipynb``; the sandbox gets the flat copy the
    test is written for (``<stem>.ipynb`` next to ``tests/``), and the test passes there."""
    notebook = intake(folder, INTAKE_TEST + INVENTORY_TEST).under_test(INTAKE)
    assert notebook.folder.notebook_files[INTAKE] == f"bronze/{INTAKE}.ipynb"
    assert notebook.test is not None
    seen: dict[str, bytes] = {}
    real = sandbox.run_test_files

    async def spy(
        files: Mapping[str, bytes],
        *,
        notebook: str,
        test: str,
        settings: SandboxSettings,
        collect: str | None = None,
    ) -> SandboxRun:
        seen.update(files)
        return await real(files, notebook=notebook, test=test, settings=settings, collect=collect)

    monkeypatch.setattr(unit, "run_test_files", spy)
    report = await unit.run_unit_test(notebook, SANDBOX)
    assert report.sufficient, report.summary
    assert seen == flat_test_copy(INTAKE, notebook.data, notebook.test, notebook.source_fixtures())
    assert f"{INTAKE}.ipynb" in seen
    assert f"bronze/{INTAKE}.ipynb" not in seen


async def test_a_notebook_below_full_coverage_fails_the_unit_test(folder: Folder) -> None:
    code = INTAKE_CODE.replace(
        '    knots.fetch("inventory")', '    knots.fetch("inventory")  # pragma: no cover'
    )
    notebook = intake(folder, INTAKE_TEST, code).under_test(INTAKE)
    report = await unit.run_unit_test(notebook, SANDBOX)
    assert report.passed
    assert report.coverage_percent < 100.0
    assert report.uncovered_lines == ["cell 1: line 5"]
    assert unit.unit_failures(report) == ["unit_test:coverage"]
    outcome = await checks.unit_check(notebook, CheckSettings(sandbox=SANDBOX))
    assert (outcome.name, outcome.passed) == ("unit_test", False)
    assert outcome.lines == ["unit_test:coverage", "uncovered cell 1: line 5"]


async def test_a_failing_test_is_named(folder: Folder) -> None:
    failing = INTAKE_TEST.replace(b"07:42:00", b"07:43:00") + INVENTORY_TEST
    notebook = intake(folder, failing).under_test(INTAKE)
    report = await unit.run_unit_test(notebook, SANDBOX)
    assert not report.passed
    assert unit.unit_failures(report) == ["unit_test:test_events_propose_the_newest_alert"]


async def test_a_lint_problem_fails_before_the_sandbox(folder: Folder) -> None:
    code = INTAKE_CODE.replace('knots.fetch("inventory")', 'knots.fetch("machines")')
    notebook = intake(folder, INTAKE_TEST + INVENTORY_TEST, code).under_test(INTAKE)
    report = await unit.run_unit_test(notebook, SANDBOX)
    assert (report.passed, report.tests_run) == (False, 0)
    assert "request_undeclared" in report.summary
    assert "cell 1: line 5" in report.summary
    assert unit.unit_failures(report) == ["unit_test:not_run"]


async def test_a_notebook_without_its_test_fails(folder: Folder) -> None:
    notebook = intake(folder, None).under_test(INTAKE)
    report = await unit.run_unit_test(notebook, SANDBOX)
    assert (report.passed, report.summary) == (False, "TestMissing")
