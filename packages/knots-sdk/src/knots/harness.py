"""The KNOTS test runner for one flow, inside the sandbox (``knots.sandbox test``).

It runs ``test_flow.py`` with pytest and measures line coverage of every code cell of
``flow.ipynb``. Coverage exclusions are not honoured: the exclusion list is cleared, so a
``# pragma: no cover`` line counts like any other. The report goes to the worker over the
channel; the worker validates it (``FlowTestReport``) and stores it with the commit and
both hashes. A run that ends without a report has failed.

The report counts what pytest saw. A test that tampers with pytest or coverage from the
inside could fake it; that is why the promoter reviews the test as well as the notebook,
and why CI runs the same test independently on every merge to ``main`` (ADR 0011).
"""

import json
import math
import os
from pathlib import Path
from typing import Final

from knots.notebook import Notebook, NotebookError
from knots.protocol import Op
from knots.sandbox import Config
from knots.testing import SCRIPT_DIR_ENV

MAX_SUMMARY: Final = 5000
MAX_UNCOVERED: Final = 500


class _Collector:
    """A pytest plugin that counts tests and keeps a short line per outcome."""

    def __init__(self) -> None:
        self.run: set[str] = set()
        self.failed: set[str] = set()
        self.lines: list[str] = []

    def pytest_runtest_logreport(self, report: object) -> None:
        nodeid = str(getattr(report, "nodeid", ""))
        when = getattr(report, "when", "")
        outcome = getattr(report, "outcome", "")
        name = nodeid.rsplit("::", 1)[-1][:200]
        if when == "call":
            self.run.add(nodeid)
        if outcome == "failed" and nodeid not in self.failed:
            self.run.add(nodeid)
            self.failed.add(nodeid)
            crash = getattr(getattr(report, "longrepr", None), "reprcrash", None)
            message = str(getattr(crash, "message", "")).splitlines()
            self.lines.append(f"FAILED {name} ({when}): {message[0][:200] if message else ''}")
        elif when == "call" and outcome == "passed":
            self.lines.append(f"PASSED {name}")


def _report(
    passed: bool,
    tests_run: int,
    tests_failed: int,
    coverage: float,
    uncovered: list[str],
    summary: str,
) -> dict[str, object]:
    return {
        "op": Op.REPORT.value,
        "report": {
            "passed": passed,
            "testsRun": tests_run,
            "testsFailed": tests_failed,
            "coveragePercent": coverage,
            "uncoveredLines": uncovered[:MAX_UNCOVERED],
            "summary": summary[:MAX_SUMMARY],
        },
    }


def _send(fd: int, message: dict[str, object]) -> None:
    os.write(fd, json.dumps(message, separators=(",", ":")).encode() + b"\n")


def measure(notebook_path: Path, test_path: Path, script_dir: Path) -> dict[str, object]:
    """Run the test and measure coverage; returns the report message."""
    import coverage
    import pytest

    try:
        notebook = Notebook.parse(notebook_path.read_bytes())
    except (NotebookError, OSError) as error:
        return _report(False, 0, 0, 0.0, [], f"notebook: {error}"[:MAX_SUMMARY])
    problems = notebook.lint()
    if problems:
        return _report(False, 0, 0, 0.0, [], "notebook: " + "; ".join(problems))
    script = notebook.script()
    script_dir.mkdir(parents=True, exist_ok=True)
    script_path = script_dir / notebook.script_name()
    script_path.write_text(script.text, encoding="utf-8")
    os.environ[SCRIPT_DIR_ENV] = str(script_dir)
    ini = script_dir / "pytest.ini"
    ini.write_text("[pytest]\n", encoding="utf-8")

    cov = coverage.Coverage(
        data_file=None, config_file=False, include=[str(script_path)], branch=False
    )
    cov.clear_exclude()
    collector = _Collector()
    cov.start()
    try:
        code = pytest.main(
            [
                str(test_path),
                "-q",
                "-p",
                "no:cacheprovider",
                "-c",
                str(ini),
                "--rootdir",
                str(test_path.parent),
                "--import-mode=importlib",
                "--color=no",
            ],
            plugins=[collector],
        )
    finally:
        cov.stop()
    _, statements, _, missing, _ = cov.analysis2(str(script_path))
    executable = len(statements)
    covered = executable - len(missing)
    percent = 100.0 if executable == 0 else math.floor(covered * 10000 / executable) / 100
    if missing and percent >= 100.0:
        percent = 99.99
    uncovered = []
    for line in missing:
        cell, number = script.locate(line)
        uncovered.append(f"cell {cell}: line {number}")
    tests_run, failed = len(collector.run), len(collector.failed)
    passed = int(code) == 0 and failed == 0 and tests_run > 0
    summary = "\n".join(collector.lines) or f"pytest exit code {int(code)}"
    return _report(passed, tests_run, failed, percent, uncovered, summary)


def run_test(config: Config, fd: int) -> int:
    if config.notebook is None or config.test is None:
        return 64
    workdir = Path(config.workdir)
    message = measure(workdir / config.notebook, workdir / config.test, workdir / "coverage")
    _send(fd, message)
    return 0
