"""``flow-test [NAME|PATH ...]`` in the authoring container (``make notebooks``, KN-031).

The same measurement as ``make flow-test NAME=<flow>`` on the host and as the sync in
KNOTS (``knots.harness.measure``): pytest on ``test_flow.py`` and the line coverage of
every code cell of ``flow.ipynb``, with coverage exclusions cleared. The gate is a
passing test at 100 %. Without names every flow under ``flows/`` is tested.

The difference: here the test runs **in process**, without the flow sandbox (Landlock,
seccomp and resource limits need the worker's launcher, which the container does not
have). The result is the same for a flow that only uses the SDK; the sandboxed run at
the sync is the one that counts for promotion.

Each flow runs in a fresh interpreter (``--one``), so the tests of two flows never share
modules. Exit code 0 only if every flow passes the gate.
"""

import os
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

WORK = Path(os.environ.get("KNOTS_WORK", "/home/knots/work"))
NOTEBOOK = "flow.ipynb"
TEST = "test_flow.py"


def _folders(names: Sequence[str]) -> list[Path]:
    flows = WORK / "flows"
    if not names:
        return sorted(p for p in flows.iterdir() if (p / NOTEBOOK).is_file())
    found = []
    for name in names:
        path = Path(name)
        found.append(path if path.is_dir() else flows / name)
    return found


def _number(value: object) -> float:
    return float(value) if isinstance(value, int | float) else 0.0


def one(folder: Path) -> int:
    """Measure one flow in this interpreter and print one line (and the gaps)."""
    from knots.harness import measure

    notebook, test = folder / NOTEBOOK, folder / TEST
    if not notebook.is_file() or not test.is_file():
        sys.stdout.write(f"FAIL {folder.name}: needs {NOTEBOOK} and {TEST}\n")
        return 1
    with tempfile.TemporaryDirectory(prefix="knots-flow-test-") as scratch:
        message = measure(notebook.resolve(), test.resolve(), Path(scratch) / "coverage")
    report = message.get("report")
    data = report if isinstance(report, dict) else {}
    passed = data.get("passed") is True
    coverage = _number(data.get("coveragePercent"))
    ok = passed and coverage >= 100.0
    state = "ok  " if ok else "FAIL"
    sys.stdout.write(
        f"{state} {folder.name}: tests {int(_number(data.get('testsRun')))}, "
        f"failed {int(_number(data.get('testsFailed')))}, coverage {coverage:.2f} % (in process)\n"
    )
    if not ok:
        uncovered = data.get("uncoveredLines")
        for line in uncovered if isinstance(uncovered, list) else []:
            sys.stdout.write(f"     uncovered {line}\n")
        summary = data.get("summary")
        for line in str(summary or "").splitlines():
            sys.stdout.write(f"     {line}\n")
    return 0 if ok else 1


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["--one"] and len(args) == 2:
        return one(Path(args[1]))
    if any(a.startswith("-") for a in args):
        sys.stdout.write("usage: flow-test [NAME|PATH ...]\n")
        return 2
    folders = _folders(args)
    if not folders:
        sys.stdout.write("no flows found\n")
        return 1
    results = [
        subprocess.run(  # noqa: S603 - this script, a folder name, no shell
            [sys.executable, "-I", __file__, "--one", str(folder)], check=False
        ).returncode
        for folder in folders
    ]
    return 0 if all(code == 0 for code in results) else 1


if __name__ == "__main__":
    sys.exit(main())
