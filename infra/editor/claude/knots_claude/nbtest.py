"""``make nb-test [capability]`` in the editor (NB-075, ADR 0022 E5): the notebook tests of
the person's draft, the only command Claude may run there.

The tests run with the kernel's Python (``/opt/knots/venv``) in a copy of the capability
folder in the person's temporary folder, so the draft never gets a ``__pycache__`` (which
the folder rules refuse). The copy is flat (FT-012, :func:`flat_copy`): each notebook next
to ``tests/``, as every runner of a notebook's test builds it. This is the author's quick
check: the gate in KNOTS (the worker's sandboxed tests, coverage, scenarios and shadow)
stays the one that counts.

**The lint first** (AN-071): every notebook of the draft is linted with the content lint of
KNOTS (``knots.lint``, as the sync and the promotion gate lint it), each finding printed in
its three parts (what is wrong, what to write instead, a good example). A blocking finding
makes ``make nb-test`` fail even when the tests pass: the promotion to PROD would refuse it.
Ruff's warnings (KL-20) are added where the pinned ruff exists beside this Python.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from knots.lint import Finding, Severity
from knots.lint.cli import UsageError, findings_of, pinned_ruff, report, summary

EDITOR_NOTE: Final = (
    "make nb-test: KNOTS rules only; the bank's own lint rules (AN-074) run at sync and in "
    "the promotion gate"
)
CAPABILITY: Final = re.compile(r"^[a-z][a-z_]{0,31}$")
IGNORED: Final = shutil.ignore_patterns("__pycache__", ".ipynb_checkpoints", ".pytest_cache")
TIER_FOLDERS: Final = ("bronze", "silver", "gold", "decide", "act", "enrich")
"""FT-012: the kinds' folders of a capability (``vibesoar_contracts.notebooks.KIND_FOLDERS``;
``tests/test_nbtest.py`` keeps them equal)."""


def flat_copy(folder: Path, target: Path) -> Path:
    """The flat copy a notebook's test is written for (FT-012, as the worker's sandbox
    writes it, ``vibesoar_connector_sdk.content.layout.flat_test_copy``): the folder with
    every notebook of a kind's folder next to ``tests/``, so ``Path(__file__).resolve()
    .parents[1] / "<stem>.ipynb"`` finds it. The draft itself is never changed."""
    copy = target / folder.name
    shutil.copytree(folder, copy, symlinks=True, ignore=IGNORED)
    for name in TIER_FOLDERS:
        tier = copy / name
        if tier.is_symlink() or not tier.is_dir():
            continue
        for notebook in sorted(tier.glob("*.ipynb")):
            if not notebook.is_symlink() and not (copy / notebook.name).exists():
                notebook.rename(copy / notebook.name)
    return copy


def drafts(workspace: Path) -> list[Path]:
    """The person's capability folders: ``<capability>-<date>/capabilities/<capability>``,
    newest first."""
    found = [
        p.parent
        for p in workspace.glob("*/capabilities/*/capability.yaml")
        if not p.is_symlink() and p.parent.name == p.parents[2].name.rsplit("-", 3)[0]
    ]
    return sorted(found, key=lambda p: p.parents[1].name, reverse=True)


def choose(workspace: Path, capability: str | None, cwd: Path) -> Path | None:
    found = drafts(workspace)
    if capability is not None:
        named = [p for p in found if p.name == capability]
        return named[0] if named else None
    here = [p for p in found if p == cwd or p in cwd.parents]
    if here:
        return here[0]
    return found[0] if len({p.name for p in found}) == 1 else None


def _ruff() -> Path | None:
    try:
        return pinned_ruff()
    except (UsageError, OSError):
        return None


def lint_draft(folder: Path) -> tuple[list[str], bool]:
    """The findings of every notebook of the draft as lines, and whether one is blocking.
    A notebook the lint cannot read is named as such (the sync refuses it)."""
    ruff = _ruff()
    lines: list[str] = []
    found_all: list[Finding] = []
    notebooks = sorted(
        p
        for p in folder.rglob("*.ipynb")
        if not p.is_symlink() and ".ipynb_checkpoints" not in p.parts
    )
    for notebook in notebooks:
        shown = str(notebook.relative_to(folder.parent))
        try:
            found = findings_of(notebook, ruff)
        except (UsageError, OSError, ValueError):
            lines.append(f"{shown}: the lint could not read this notebook")
            continue
        lines += report(shown, found)
        found_all += found
    lines.append(summary(len(notebooks), found_all))
    lines.append(EDITOR_NOTE)
    return lines, any(f.severity is Severity.BLOCKING for f in found_all)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    capability = args[0] if args else None
    if len(args) > 1 or (capability is not None and not CAPABILITY.match(capability)):
        sys.stderr.write("usage: make nb-test [capability]\n")
        return 2
    workspace = Path(os.environ.get("KNOTS_EDITOR_WORKSPACE", "/home/knots/drafts"))
    folder = choose(workspace, capability, Path.cwd())
    if folder is None:
        names = sorted({p.name for p in drafts(workspace)})
        sys.stderr.write(
            "make nb-test: name the capability: " + (", ".join(names) or "no open draft") + "\n"
        )
        return 2
    lines, blocking = lint_draft(folder)
    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()
    with tempfile.TemporaryDirectory(prefix="nb-test-") as scratch:
        copy = flat_copy(folder, Path(scratch))
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": scratch,
            "PYTHONDONTWRITEBYTECODE": "1",
            "LANG": "C.UTF-8",
        }
        done = subprocess.run(
            [sys.executable, "-I", "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests"],
            cwd=copy,
            env=env,
            check=False,
        )
    if done.returncode == 0 and blocking:
        sys.stdout.write("make nb-test: blocking lint findings; the promotion would refuse them\n")
        return 1
    return done.returncode


if __name__ == "__main__":  # pragma: no cover - the script entry point, tests call main()
    raise SystemExit(main())
