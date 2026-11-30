"""``python -m vibesoar_worker.flows test [NAME ...]``: run flow tests like the sync does.

Each flow's ``test_flow.py`` runs against its ``flow.ipynb`` in the flow sandbox, with
line coverage of every code cell and no coverage exclusions; the gate is a passing test
at 100 % coverage. Without names every flow in ``--root`` (default ``flows``) is tested.
This is what ``make flows-test`` (part of ``make check``), ``make flow-test NAME=<flow>``
and the CI job ``flows:test`` run. It reads the working tree, so authors can test before
committing; the sync tests the committed files again.

Exit code 0 only if every flow passes the gate. Output: one line per flow with the
result and, below 100 %, the uncovered ``cell <n>: line <m>``.
"""

import argparse
import asyncio
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from knots.repository import FLOW_ID, NOTEBOOK, TEST

from vibesoar_worker.flows.runner import report_of
from vibesoar_worker.flows.sandbox import SandboxSettings, run_flow_test


def _flows(root: Path, names: Sequence[str]) -> list[Path]:
    if names:
        return [root / name for name in names]
    return sorted(
        p
        for p in root.iterdir()
        if p.is_dir() and (p / NOTEBOOK).exists() and FLOW_ID.match(p.name)
    )


async def _test(folder: Path, settings: SandboxSettings) -> bool:
    notebook, test = folder / NOTEBOOK, folder / TEST
    if not FLOW_ID.match(folder.name) or not notebook.is_file() or not test.is_file():
        sys.stdout.write(f"FAIL {folder.name}: needs {NOTEBOOK} and {TEST}\n")
        return False
    outcome = await run_flow_test(notebook.read_bytes(), test.read_bytes(), settings=settings)
    report = report_of(outcome.report, outcome.error_summary, datetime.now(UTC))
    ok = report.sufficient
    state = "ok  " if ok else "FAIL"
    sys.stdout.write(
        f"{state} {folder.name}: tests {report.tests_run}, failed {report.tests_failed}, "
        f"coverage {report.coverage_percent:.2f} %\n"
    )
    if not ok:
        for line in report.uncovered_lines:
            sys.stdout.write(f"     uncovered {line}\n")
        for line in report.summary.splitlines():
            sys.stdout.write(f"     {line}\n")
    return ok


async def _run(root: Path, names: Sequence[str]) -> int:
    settings = SandboxSettings()
    folders = _flows(root, names)
    if not folders:
        sys.stdout.write(f"no flows in {root}\n")
        return 1
    results = [await _test(folder, settings) for folder in folders]
    return 0 if all(results) else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m vibesoar_worker.flows")
    commands = parser.add_subparsers(dest="command", required=True)
    test = commands.add_parser("test", help="run flow tests with the 100 % coverage gate")
    test.add_argument("names", nargs="*", help="flow folders (default: all)")
    test.add_argument("--root", type=Path, default=Path("flows"))
    args = parser.parse_args(argv)
    return asyncio.run(_run(args.root, list(args.names)))
