"""vs-repo-lint: the repository rules over KNOTS's own code (VL-1: no comments, except a
workaround or an external dependency).

  vs-repo-lint all                check, rules and private, in one block (make repo-lint)
  vs-repo-lint check              VL-1 on the Python files: the baseline, the ratchet and
                                  the suppressions that name no rule
  vs-repo-lint rules              VL-4, VL-5, VL-7, VL-8 and VL-10 over the Python files
  vs-repo-lint private            VL-11: no value of the owner's site file or deny list in
                                  a file git would publish (--site-dir, default infra/site)
  vs-repo-lint baseline --shrink  lower the baseline to today's counts (never raises one)
  vs-repo-lint baseline --initial write the baseline from today's counts (its first version)

The findings are grouped by rule, each group with its fix and example once, and the last
line is the summary. TypeScript and JavaScript are checked by the ESLint rules
knots/vl-1-no-comments and knots/vl-1-named-suppressions in `make lint`; the baseline
commands count them through ESLint. Exit 0 clean, 1 with a finding or a raised baseline,
2 for a usage or tool error.
"""

import argparse
import json
import sys
from collections.abc import Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from functools import partial
from multiprocessing import get_context
from pathlib import Path
from typing import Final

from vibesoar_lint.baseline import (
    BASELINE_FILE,
    BaselineError,
    Excess,
    excesses,
    load_baseline,
    ratchet_raises,
    shrunk,
    write_baseline,
)
from vibesoar_lint.comments import (
    Refusal,
    UnreadableSourceError,
    counted_lines,
    parse,
    python_comments,
    refusals_in,
)
from vibesoar_lint.findings import Finding, RuleText
from vibesoar_lint.private_scan import RULE as VL_11
from vibesoar_lint.private_scan import (
    SITE_DIR,
    PrivateScanError,
    Sources,
    load_needles,
    private_findings,
    sources_note,
)
from vibesoar_lint.report import block_lines
from vibesoar_lint.repository import PYTHON_RULES, rule_findings
from vibesoar_lint.rule import VL_1, message, suppression_message
from vibesoar_lint.scope import Scope, ScopeError, load_scope, python_files, repository_files
from vibesoar_lint.suppressions import Suppression, counts_per_rule, suppressions_in, unnamed
from vibesoar_lint.tools import ToolError, eslint_counts_output

PROGRAM: Final = "vs-repo-lint"
ESLINT_COUNTER: Final = "packages/lint/eslint/count.mjs"
EXIT_CLEAN: Final = 0
EXIT_FINDINGS: Final = 1
EXIT_USAGE: Final = 2
SCAN_WORKERS: Final = 4
SCAN_CHUNK: Final = 64
WORKER_START: Final = "forkserver"


@dataclass(frozen=True)
class FileScan:
    refusals: list[Refusal]
    suppressions: list[Suppression]


@dataclass(frozen=True)
class PythonScan:
    files: dict[str, FileScan]

    def counts(self) -> dict[str, int]:
        return {
            path: count
            for path, scanned in self.files.items()
            if (count := counted_lines(scanned.refusals)) > 0
        }

    def suppression_counts(self) -> dict[str, int]:
        found = (s for scanned in self.files.values() for s in scanned.suppressions)
        return dict(counts_per_rule(found))


@dataclass(frozen=True)
class Outcome:
    findings: list[Finding]
    ran: tuple[RuleText, ...]
    suppressions: dict[str, int] | None = None
    notes: tuple[str, ...] = ()


def scan_file(root: Path, path: str) -> FileScan:
    source = (root / path).read_bytes()
    comments = python_comments(path, source)
    return FileScan(refusals_in(comments, parse(path, source)), suppressions_in(comments))


def scan_python(root: Path, scope: Scope) -> PythonScan:
    paths = python_files(root, scope)
    with ProcessPoolExecutor(SCAN_WORKERS, mp_context=get_context(WORKER_START)) as pool:
        found = pool.map(partial(scan_file, root), paths, chunksize=SCAN_CHUNK)
        return PythonScan(dict(zip(paths, found, strict=True)))


def eslint_counts(root: Path) -> dict[str, int]:
    document = json.loads(eslint_counts_output(root, ESLINT_COUNTER))
    if not isinstance(document, dict):
        raise ToolError("the ESLint counter prints an object of counts")
    counts: dict[str, int] = {}
    for path, count in document.items():
        if not isinstance(path, str) or not isinstance(count, int):
            raise ToolError("the ESLint counter prints an object of counts")
        counts[path] = count
    return counts


def out(line: str) -> None:
    sys.stdout.write(line + "\n")


def comment_findings(excess: Excess, refused: list[Refusal]) -> list[Finding]:
    return [
        Finding(excess.path, refusal.line, VL_1, message(refusal, excess.count, excess.allowed))
        for refusal in refused
    ]


def unnamed_suppression_findings(scan: PythonScan) -> list[Finding]:
    return [
        Finding(path, suppression.line, VL_1, suppression_message(suppression))
        for path, scanned in scan.files.items()
        for suppression in unnamed(scanned.suppressions)
    ]


def ratchet_findings(root: Path) -> list[Finding]:
    return [
        Finding(
            BASELINE_FILE,
            0,
            VL_1,
            f"version {found.revision} raises {len(found.paths)} entries (first "
            f"{found.paths[0]}); the baseline only shrinks, run `uv run {PROGRAM} baseline "
            "--shrink` and remove the new comments",
        )
        for found in ratchet_raises(root)
    ]


def comments_outcome(root: Path) -> Outcome:
    scan = scan_python(root, load_scope(root))
    baseline = load_baseline(root)
    over = excesses(baseline, scan.counts())
    found = [
        *(f for excess in over for f in comment_findings(excess, scan.files[excess.path].refusals)),
        *unnamed_suppression_findings(scan),
        *ratchet_findings(root),
    ]
    left = (
        f"baseline: {sum(baseline.values())} comment lines of {len(baseline)} files left in "
        f"{BASELINE_FILE}"
    )
    return Outcome(found, (VL_1,), scan.suppression_counts(), (left,))


def rules_outcome(root: Path) -> Outcome:
    return Outcome(rule_findings(root), PYTHON_RULES)


def site_folder_shown(root: Path, site_dir: Path) -> str:
    """The site folder as the note names it: relative to the scanned tree, or only as the
    folder given, so the note never carries an absolute path and with it a user name."""
    absolute = site_dir.resolve()
    if absolute.is_relative_to(root.resolve()):
        return absolute.relative_to(root.resolve()).as_posix()
    return "the --site-dir folder"


def private_outcome(root: Path, site_dir: Path | None) -> Outcome:
    folder = site_dir if site_dir is not None else root / SITE_DIR
    needles, sources = load_needles(folder)
    if site_dir is not None and sources == Sources(site_file=False, words_file=False):
        raise PrivateScanError(
            f"{site_folder_shown(root, folder)} holds no site file and no deny list"
        )
    note = sources_note(sources, site_folder_shown(root, folder))
    return Outcome(private_findings(root, needles), (VL_11,), notes=(note,))


def both(first: Outcome, *others: Outcome) -> Outcome:
    return Outcome(
        [*first.findings, *(f for other in others for f in other.findings)],
        (*first.ran, *(rule for other in others for rule in other.ran)),
        first.suppressions,
        (*first.notes, *(note for other in others for note in other.notes)),
    )


def printed(outcome: Outcome) -> int:
    for line in block_lines(
        PROGRAM,
        outcome.findings,
        outcome.ran,
        suppressions=outcome.suppressions,
        notes=outcome.notes,
    ):
        out(line)
    return EXIT_FINDINGS if outcome.findings else EXIT_CLEAN


def counts_today(root: Path) -> dict[str, int]:
    scope = load_scope(root)
    listed = {path for path in repository_files(root) if scope.covers(path)}
    linted = {path: count for path, count in eslint_counts(root).items() if path in listed}
    return {**scan_python(root, scope).counts(), **linted}


def baseline(root: Path, *, initial: bool) -> int:
    counts = counts_today(root)
    written = counts if initial else shrunk(load_baseline(root), counts)
    write_baseline(root, written)
    out(f"{PROGRAM}: wrote {BASELINE_FILE}, {sum(written.values())} lines in {len(written)} files")
    return EXIT_CLEAN


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog=PROGRAM,
        description=(__doc__ or "").splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(__doc__ or "").split("\n", 2)[-1],
    )
    root.add_argument("--root", default=".", help="the repository root (default: .)")
    root.add_argument(
        "--site-dir",
        default=None,
        help=f"the folder of site.env and private-words.txt for VL-11 (default: {SITE_DIR})",
    )
    commands = root.add_subparsers(dest="command", required=True)
    commands.add_parser("all", help="check, rules and private, in one block")
    commands.add_parser("check", help="VL-1 on the Python files: baseline, ratchet, suppressions")
    commands.add_parser("rules", help="VL-4, VL-5, VL-7, VL-8 and VL-10 over the Python files")
    commands.add_parser("private", help="VL-11: no value of the owner's site in the tree")
    writing = commands.add_parser("baseline", help="write the baseline from today's counts")
    mode = writing.add_mutually_exclusive_group(required=True)
    mode.add_argument("--shrink", action="store_true", help="lower entries, never raise one")
    mode.add_argument("--initial", action="store_true", help="the file's first version only")
    return root


def run(argv: Sequence[str]) -> int:
    arguments = parser().parse_args(argv)
    root = Path(str(arguments.root))
    site_dir = None if arguments.site_dir is None else Path(str(arguments.site_dir))
    try:
        if arguments.command == "all":
            return printed(
                both(comments_outcome(root), rules_outcome(root), private_outcome(root, site_dir))
            )
        if arguments.command == "private":
            return printed(private_outcome(root, site_dir))
        if arguments.command == "check":
            return printed(comments_outcome(root))
        if arguments.command == "rules":
            return printed(rules_outcome(root))
        return baseline(root, initial=bool(arguments.initial))
    except (
        BaselineError,
        PrivateScanError,
        ScopeError,
        ToolError,
        UnreadableSourceError,
        OSError,
    ) as error:
        sys.stderr.write(f"{PROGRAM}: {error}\n")
        return EXIT_USAGE


def main() -> None:
    sys.exit(run(sys.argv[1:]))
