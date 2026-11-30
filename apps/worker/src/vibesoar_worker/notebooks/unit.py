"""The ``unit_test`` check: ``tests/test_<stem>.py`` of a notebook in the sandbox, line
coverage of every code cell, 100 % (``# pragma: no cover`` is not honoured), as
``FlowRunner.test`` does for a flow.

Before the sandbox starts, the notebook is linted with its file name
(``knots.notebook.Notebook.lint``: imports, syntax, ``kind_mismatch``,
``request_name_not_literal``, ``request_undeclared``, literal undeclared inputs and
outputs); a lint problem fails the check without running anything. The test gets the
notebook, itself and its source's fixtures, nothing else of the folder, in the flat copy
(``layout.flat_test_copy``, FT-012): the test finds ``<stem>.ipynb`` next to ``tests/``.
"""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Final

from knots.notebook import Notebook, NotebookError

from vibesoar_connector_sdk.content.layout import flat_test_copy
from vibesoar_contracts.flows import REQUIRED_COVERAGE, FlowTestReport
from vibesoar_contracts.notebooks import NotebookGateCheckName
from vibesoar_worker.flows.runner import failed_report, report_of
from vibesoar_worker.flows.sandbox import SandboxSettings
from vibesoar_worker.notebooks.folder import NotebookUnderTest
from vibesoar_worker.notebooks.sandbox import run_test_files

UNIT_TEST: Final = NotebookGateCheckName.UNIT_TEST.value
TEST_MISSING: Final = "TestMissing"
MAX_LINT: Final = 2000

Clock = Callable[[], datetime]


def _now() -> datetime:
    return datetime.now(UTC)


def lint_summary(notebook: NotebookUnderTest) -> str | None:
    """The lint problems of the notebook with its file name, or ``None``. Problems name
    cells, lines, metadata paths and codes, never content."""
    try:
        problems = Notebook.parse(notebook.data).lint(notebook.stem)
    except NotebookError:
        return "notebook: NotebookInvalid"
    if not problems:
        return None
    return ("notebook: " + "; ".join(problems))[:MAX_LINT]


async def run_unit_test(
    notebook: NotebookUnderTest, settings: SandboxSettings, *, now: Clock = _now
) -> FlowTestReport:
    """The notebook's test report; a run without a valid report fails."""
    ran_at = now()
    test = notebook.test
    if test is None:
        return failed_report(TEST_MISSING, ran_at)
    problems = lint_summary(notebook)
    if problems is not None:
        return failed_report(problems, ran_at)
    files = flat_test_copy(notebook.stem, notebook.data, test, notebook.source_fixtures())
    run = await run_test_files(
        files, notebook=notebook.file, test=notebook.test_file, settings=settings
    )
    return report_of(run.outcome.report, run.outcome.error_summary, ran_at)


def unit_failures(report: FlowTestReport) -> list[str]:
    """The failed test ids of a report: ``unit_test:<test>`` for each failed test,
    ``unit_test:coverage`` below 100 %, ``unit_test:not_run`` for a run without tests."""
    failed = [
        f"{UNIT_TEST}:{line.split(' ', 2)[1]}"[:128]
        for line in report.summary.splitlines()
        if line.startswith("FAILED ") and len(line.split(" ", 2)) > 1
    ]
    if report.tests_run == 0 or (not report.passed and not failed):
        failed.append(f"{UNIT_TEST}:not_run" if report.tests_run == 0 else f"{UNIT_TEST}:failed")
    if report.tests_run > 0 and report.coverage_percent < REQUIRED_COVERAGE:
        failed.append(f"{UNIT_TEST}:coverage")
    return list(dict.fromkeys(failed))


__all__ = ["UNIT_TEST", "lint_summary", "run_unit_test", "unit_failures"]
