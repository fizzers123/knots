"""``python -m vibesoar_worker.notebooks``: ``test`` runs every check of every notebook in
the working tree (``make notebooks-test``, in ``make check`` and CI ``notebooks:test``);
``scenario-child`` is one flow scenario of the worker's job in a confined child process.

``test [--root capabilities] [<capability>/<stem> ...]``: one line per notebook with each
check's result, below it the failed test ids, expectation ids and reason codes and the
uncovered ``cell <n>: line <m>``. Folders and notebooks that are refused are failures. An
empty or missing root has ``0 notebooks`` and passes. Flow scenarios need a scratch
database server (``vibesoar_worker.flows.scenarios.check_server``):
``VIBESOAR_TEST_DATABASE_URL``, else ``VIBESOAR_SCENARIOS_SERVER_URL``, else a local
``VIBESOAR_DATABASE_URL`` (a fresh clone's ``.env``, one line says so). A refused server
is printed once; the notebooks that need none still run. Exit code 0 only if every
notebook passed every check.
"""

import argparse
import asyncio
import logging
import sys
import time
from collections.abc import Sequence
from pathlib import Path

import structlog

from vibesoar_worker.notebooks.checks import CheckSettings, NotebookReport, check_notebook
from vibesoar_worker.notebooks.folder import NotebookFilesError, working_tree


def _describe(report: NotebookReport) -> list[str]:
    word = "ok  " if report.passed else "FAIL"
    parts = ", ".join(
        f"{c.name} {'ok' if c.passed else 'FAILED'}" + (f" ({c.summary})" if c.summary else "")
        for c in report.checks
    )
    lines = [f"{word} {report.notebook_id} [{report.kind.value}]: {parts}"]
    for check in report.checks:
        lines += [f"     {check.name}: {line}" for line in check.lines]
    return lines


def _refused(label: str, error: NotebookFilesError) -> list[str]:
    lines = [f"FAIL {label}: {error.code}"]
    lines += [f"     {refusal}" for refusal in error.refusals[:20]]
    return lines


async def _server() -> str | None:
    """The scratch database server (``check_server``), resolved in the CLI's own loop;
    its one line, the local fallback or the refusal, goes to stdout first."""
    from vibesoar_worker.flows.scenarios import (
        ScenarioRunError,
        check_server,
        describe_check_server,
    )

    try:
        server = await check_server()
    except ScenarioRunError as error:
        sys.stdout.write(f"scenario server: {error.summary}\n")
        return None
    line = describe_check_server(server)
    if line is not None:
        sys.stdout.write(f"{line}\n")
    return server.url


async def _run(root: Path, names: Sequence[str]) -> int:
    started = time.monotonic()
    notebooks, refused = await asyncio.to_thread(working_tree, root)
    if names:
        wanted = set(names)
        notebooks = [n for n in notebooks if n.notebook_id in wanted]
        refused = [r for r in refused if any(r[0].endswith(f"/{n}.ipynb") for n in wanted)]
    for label, error in refused:
        sys.stdout.write("\n".join(_refused(label, error)) + "\n")
    needs_server = any(not n.declares_requests for n in notebooks)
    settings = CheckSettings(scenario_server=await _server() if needs_server else None, root=root)
    reports = [await check_notebook(n, settings) for n in notebooks]
    for report in reports:
        sys.stdout.write("\n".join(_describe(report)) + "\n")
    passed = sum(1 for r in reports if r.passed)
    if not reports and not refused:
        sys.stdout.write(f"0 notebooks in {root}\n")
        return 0
    sys.stdout.write(
        f"{passed} of {len(reports)} notebooks passed in {root}"
        f" ({len(refused)} refused) in {time.monotonic() - started:.1f} s\n"
    )
    return 0 if passed == len(reports) and not refused else 1


def _quiet() -> None:
    """The in-process mock world logs every request; the CLI prints its own summary."""
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.WARNING))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m vibesoar_worker.notebooks")
    commands = parser.add_subparsers(dest="command", required=True)
    test = commands.add_parser("test", help="every check of every notebook (make notebooks-test)")
    test.add_argument("names", nargs="*", help="notebook ids <capability>/<stem> (default: all)")
    test.add_argument("--root", type=Path, default=Path("capabilities"))
    commands.add_parser("scenario-child", help="internal: one flow scenario of the worker")
    args = parser.parse_args(argv)
    if args.command == "scenario-child":
        from vibesoar_worker.notebooks.jobs import scenario_child_main

        return scenario_child_main()
    _quiet()
    return asyncio.run(_run(args.root, list(args.names)))


__all__ = ["main"]
