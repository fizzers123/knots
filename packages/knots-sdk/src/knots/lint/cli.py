"""``vs-lint``: the content lint on files, and the catalog. The only module of
:mod:`knots.lint` that reads or writes files.

- ``vs-lint check [--ruff] [--scenarios <dir>] <path>...``: notebooks (``.ipynb``), legacy
  flow folders (with a ``flow.ipynb``), action scripts (``.py``), and playbooks and
  detection rules (``.yaml``, AN-073). A detection rule's tests are the scenarios beside it
  (``scenarios/*.yaml`` of the flow folder, ``<capability>/scenarios/<notebook>/`` of a
  notebook); a flow folder's ``rules/*.yaml`` are compared with its parameters cell; a
  playbook's branches with the response suite given by ``--scenarios <dir>``. The approval
  rule of a playbook (KL-21) needs the action catalog, so it runs in the playbook loader and
  not here. Each finding is one line
  ``<path>:<location> <rule id> <severity> <title>``, then its message, fix and example
  indented, then one summary line. Exit 0 clean (warnings alone too), 1 with a blocking
  finding, 2 for a usage error. ``--ruff`` adds ruff's warnings (KL-20) with the ruff of
  ``uv.lock`` beside this Python (the dev dependency; offline), and refuses another
  version.
- ``vs-lint catalog [--check] [--output docs/lint-rules.md]``: writes the catalog, or
  with ``--check`` exits 1 when the file is not current. The entries of the other rule
  sets come from the entry point group ``knots.lint.catalog`` (only this command loads
  it); a required provider that is missing or fails is exit 2, never skipped.
"""

import argparse
import subprocess
import sys
from collections.abc import Sequence
from importlib.metadata import entry_points
from pathlib import Path
from typing import Final, NoReturn

from knots._json import Json
from knots.lint import (
    Content,
    ContentKind,
    Finding,
    LintContext,
    LintError,
    Severity,
    lint,
    notebook_bytes_content,
    script_bytes_content,
    with_context,
)
from knots.lint._ruff import RUFF_VERSION, ruff_command, ruff_findings, ruff_source
from knots.lint._yaml import YamlRefusedError, documents, kind_of, parse, yaml_content
from knots.lint.catalog import (
    CATALOG_GROUP,
    CATALOG_PATH,
    REQUIRED_PROVIDERS,
    CatalogEntry,
    SourceError,
    render,
)

FLOW_FILE: Final = "flow.ipynb"
RULES_FOLDER: Final = "rules"
SCENARIOS_FOLDER: Final = "scenarios"
YAML_SUFFIXES: Final = (".yaml", ".yml")
NO_CATALOG_NOTE: Final = (
    "vs-lint: KL-21 (approvals of high and critical steps) needs the action catalog and "
    "runs in the playbook loader, not here"
)
EXIT_CLEAN: Final = 0
EXIT_BLOCKING: Final = 1
EXIT_USAGE: Final = 2
RUFF_TIMEOUT_SECONDS: Final = 60


class UsageError(Exception):
    pass


def _out(text: str) -> None:
    sys.stdout.write(text + "\n")


def yaml_files(folder: Path) -> tuple[Json, ...] | None:
    """The parsed ``*.yaml`` of a folder, ``None`` without the folder."""
    if not folder.is_dir():
        return None
    return documents(p.read_bytes() for p in sorted(folder.glob("*.yaml")))


def flow_context(folder: Path) -> LintContext:
    return LintContext(
        scenarios=yaml_files(folder / SCENARIOS_FOLDER) or (),
        rule_files=yaml_files(folder / RULES_FOLDER),
    )


def yaml_content_of(path: Path, suite: Path | None) -> Content:
    data = path.read_bytes()
    try:
        document = parse(data)
    except YamlRefusedError:
        document = None
    kind = kind_of(document)
    if kind is None and isinstance(document, dict):
        msg = f"{path}: a playbook has appliesTo and a detection rule has detection"
        raise UsageError(msg)
    if kind is None and path.parent.name == RULES_FOLDER:
        kind = ContentKind.DETECTION_RULE
    if kind is ContentKind.DETECTION_RULE:
        tests = yaml_files(path.parent.parent / SCENARIOS_FOLDER) or ()
        return yaml_content(kind, data, LintContext(scenarios=tests))
    scenarios = None if suite is None else yaml_files(suite)
    return yaml_content(ContentKind.PLAYBOOK, data, LintContext(scenarios=scenarios))


def content_of(path: Path, suite: Path | None = None) -> Content:
    if path.is_dir():
        flow = path / FLOW_FILE
        if not flow.is_file():
            msg = f"{path}: a folder is a legacy flow only with a {FLOW_FILE}"
            raise UsageError(msg)
        return with_context(notebook_bytes_content(flow.read_bytes()), flow_context(path))
    if not path.is_file():
        msg = f"{path}: no such file"
        raise UsageError(msg)
    if path.suffix == ".ipynb":
        tests = yaml_files(path.parent.parent / SCENARIOS_FOLDER / path.stem) or ()
        content = notebook_bytes_content(path.read_bytes(), path.stem)
        return with_context(content, LintContext(scenarios=tests))
    if path.suffix == ".py":
        return script_bytes_content(path.read_bytes())
    if path.suffix in YAML_SUFFIXES:
        return yaml_content_of(path, suite)
    msg = (
        f"{path}: not a notebook (.ipynb), a flow folder, an action script (.py), or a "
        "playbook or detection rule (.yaml)"
    )
    raise UsageError(msg)


def is_playbook(path: Path) -> bool:
    if path.suffix not in YAML_SUFFIXES or not path.is_file():
        return False
    try:
        return kind_of(parse(path.read_bytes())) is ContentKind.PLAYBOOK
    except YamlRefusedError:
        return False


def findings_of(path: Path, ruff: Path | None = None, suite: Path | None = None) -> list[Finding]:
    content = content_of(path, suite)
    found = lint(content)
    if ruff is not None:
        found += ruff_of(content, ruff)
    return found


def _run(command: list[str], data: bytes) -> bytes:
    done = subprocess.run(  # noqa: S603 - the pinned ruff of this venv, fixed arguments
        command, input=data, capture_output=True, check=False, timeout=RUFF_TIMEOUT_SECONDS
    )
    if done.returncode != 0:
        msg = f"ruff failed (exit {done.returncode})"
        raise UsageError(msg)
    return done.stdout


def pinned_ruff() -> Path:
    """The ruff of ``uv.lock``, installed beside this Python by ``uv sync``."""
    binary = Path(sys.executable).parent / "ruff"
    if not binary.is_file():
        msg = "--ruff needs the ruff of uv.lock beside this Python (run it with uv run)"
        raise UsageError(msg)
    version = _run([str(binary), "--version"], b"").decode().strip()
    if version != f"ruff {RUFF_VERSION}":
        msg = f"--ruff needs ruff {RUFF_VERSION}, the version of uv.lock"
        raise UsageError(msg)
    return binary


def ruff_of(content: Content, binary: Path) -> list[Finding]:
    source = ruff_source(content)
    if source is None:
        return []
    report = _run(ruff_command(str(binary)), source.text.encode())
    try:
        return ruff_findings(content, source, report)
    except LintError as error:
        raise UsageError(str(error)) from error


def report(path: str, findings: Sequence[Finding]) -> list[str]:
    lines: list[str] = []
    for f in findings:
        lines += [
            f"{path}:{f.location.key()} {f.rule_id} {f.severity.value} {f.title}",
            f"  message: {f.message}",
            f"  fix: {f.fix}",
            f"  example: {f.example}",
        ]
    return lines


def summary(files: int, findings: Sequence[Finding]) -> str:
    blocking = sum(1 for f in findings if f.severity is Severity.BLOCKING)
    warnings = len(findings) - blocking
    return f"vs-lint: {files} file(s), {blocking} blocking, {warnings} warning(s)"


def exit_code(findings: Sequence[Finding]) -> int:
    if any(f.severity is Severity.BLOCKING for f in findings):
        return EXIT_BLOCKING
    return EXIT_CLEAN


def check(paths: Sequence[str], *, with_ruff: bool = False, suite: str | None = None) -> int:
    every: list[Finding] = []
    lines: list[str] = []
    suite_path = None if suite is None else Path(suite)
    try:
        if suite_path is not None and not suite_path.is_dir():
            msg = f"{suite}: --scenarios names a folder"
            raise UsageError(msg)
        ruff = pinned_ruff() if with_ruff else None
        for name in paths:
            found = findings_of(Path(name), ruff, suite_path)
            lines += report(name, found)
            every += found
    except UsageError as error:
        sys.stderr.write(f"vs-lint: {error}\n")
        return EXIT_USAGE
    for line in lines:
        _out(line)
    if any(is_playbook(Path(name)) for name in paths):
        _out(NO_CATALOG_NOTE)
    _out(summary(len(paths), every))
    return exit_code(every)


class CatalogError(Exception):
    pass


def _provided(name: str, provider: object) -> list[CatalogEntry]:
    if not callable(provider):
        raise CatalogError(f"the catalog provider {name} is not callable")
    provided = provider()
    if not isinstance(provided, tuple):
        raise CatalogError(f"the catalog provider {name} returns a tuple of CatalogEntry")
    entries: list[CatalogEntry] = []
    for entry in provided:
        if not isinstance(entry, CatalogEntry):
            raise CatalogError(f"the catalog provider {name} returns a tuple of CatalogEntry")
        entries.append(entry)
    return entries


def catalog_entries() -> tuple[CatalogEntry, ...]:
    """The entries of the other rule sets, from the entry point group ``knots.lint.catalog``.
    A required provider that is missing, cannot be loaded or returns anything but a tuple
    of :class:`CatalogEntry` is a :class:`CatalogError`."""
    found = {point.name: point for point in entry_points(group=CATALOG_GROUP)}
    missing = sorted(REQUIRED_PROVIDERS - found.keys())
    if missing:
        raise CatalogError(f"no catalog provider {', '.join(missing)} in {CATALOG_GROUP}")
    entries: list[CatalogEntry] = []
    for name in sorted(found):
        try:
            provider: object = found[name].load()
        except (ImportError, AttributeError) as error:
            raise CatalogError(f"the catalog provider {name} cannot be loaded") from error
        entries += _provided(name, provider)
    return tuple(entries)


def catalog(output: str, *, only_check: bool) -> int:
    path = Path(output)
    try:
        text = render(entries=catalog_entries())
    except (CatalogError, SourceError) as error:
        sys.stderr.write(f"vs-lint: {error}\n")
        return EXIT_USAGE
    if only_check:
        current = path.is_file() and path.read_text(encoding="utf-8") == text
        if not current:
            sys.stderr.write(f"vs-lint: {output} is not current; run `uv run vs-lint catalog`\n")
            return EXIT_BLOCKING
        return EXIT_CLEAN
    path.write_text(text, encoding="utf-8")
    _out(f"vs-lint: wrote {output}")
    return EXIT_CLEAN


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="vs-lint", description="The KNOTS content lint.")
    commands = root.add_subparsers(dest="command", required=True)
    checking = commands.add_parser(
        "check",
        help="lint notebooks, legacy flow folders, action scripts, playbooks and detection rules",
    )
    checking.add_argument(
        "paths", nargs="+", help="a .ipynb, a flow folder, a .py script or a .yaml file"
    )
    checking.add_argument(
        "--scenarios", help="the response suite folder a playbook's branches are checked against"
    )
    checking.add_argument(
        "--ruff", action="store_true", help="add ruff's warnings (the pinned ruff of uv.lock)"
    )
    cataloguing = commands.add_parser("catalog", help=f"write {CATALOG_PATH} from the rules")
    cataloguing.add_argument("--check", action="store_true", help="exit 1 when not current")
    cataloguing.add_argument("--output", default=CATALOG_PATH, help="the catalog's path")
    return root


def run(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    command: str = args.command
    if command == "check":
        paths: list[str] = args.paths
        with_ruff: bool = args.ruff
        suite: str | None = args.scenarios
        return check(paths, with_ruff=with_ruff, suite=suite)
    output: str = args.output
    only_check: bool = args.check
    return catalog(output, only_check=only_check)


def main() -> NoReturn:
    sys.exit(run())
