"""OS-005: a finished wave's files live in ``docs/history/<wave>/``, and nothing names them
where they used to be.

A wave keeps its backlog, progress and summary at the root while it runs and moves them to
``docs/history/<wave>/`` when it ends. A stranger must never find a name that is not where it
says, so every reference outside the history, a link or a bare name, gives the history path.
The history itself is never rewritten: only its links are kept working. The files of the
waves still at the root are the orchestrator's working copy and move with their wave.
"""

import posixpath
import re
import shutil
import subprocess
from pathlib import Path
from typing import Final

import pytest

ROOT = Path(__file__).resolve().parents[4]
HISTORY: Final = "docs/history"
GIT = shutil.which("git") or "/usr/bin/git"
THIS_TEST: Final = "packages/knots-sdk/tests/lint/test_history.py"

ROOT_WAVES: Final = {
    "ANALYST": "running",
    "OPENSOURCE": "running",
    "PROMOTION": "planned, not run",
}
"""The waves whose files stay at the root. A new wave is added here when it starts, and
leaves when its files move to the history."""

WAVE_FILE: Final = re.compile(
    r"(?:([A-Z]+)_(?:BACKLOG|PROGRESS|SUMMARY|PLAN)|PROGRESS|SUMMARY)\.md"
)

NAME_AS_TEST_DATA: Final = {
    ("apps/web/src/shell/brand.test.ts", "docs/history/vibesoar/VIBESOAR_BACKLOG.md"),
    ("apps/web/src/shell/test/brandName.ts", "docs/history/vibesoar/VIBESOAR_BACKLOG.md"),
}
"""Files that use a history file's name as a sample of the uppercase spelling, not as a
reference to the file."""

PATH_CHARACTER: Final = r"[A-Za-z0-9_./-]"
MARKDOWN_LINK: Final = re.compile(r"\]\(([^)\s#]+)(?:#[^)\s]*)?\)")
URL_SCHEME: Final = re.compile(r"[a-z][a-z0-9+.-]*:")
"""A link with a scheme (``https:``, ``mailto:``, ``attachment:``) names no file."""


def git(*arguments: str) -> list[str]:
    return subprocess.run(  # noqa: S603 - git lists or searches the tracked files
        [GIT, *arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    ).stdout.splitlines()


def history_files() -> dict[str, str]:
    """Each history file's name, with its folder under ``docs/history``."""
    files = [path for path in git("ls-files", f"{HISTORY}/*/*") if path.count("/") == 3]
    names = [posixpath.basename(path) for path in files]
    assert len(set(names)) == len(names), "two history files share a name"
    return {posixpath.basename(path): posixpath.dirname(path) for path in files}


def root_wave_files() -> list[str]:
    return [
        path
        for path in git("ls-files", "--", "*.md")
        if "/" not in path and WAVE_FILE.fullmatch(path)
    ]


def root_wave(path: str) -> str | None:
    match = WAVE_FILE.fullmatch(path)
    return None if match is None or "/" in path else match.group(1)


def kept_at_the_root(path: str) -> bool:
    return root_wave(path) in ROOT_WAVES


def running_wave_file(path: str) -> bool:
    wave = root_wave(path)
    return wave is not None and ROOT_WAVES.get(wave) == "running"


def names_the_history_path(path: str, named: str, target: str) -> bool:
    """``named`` is the target from the repository root, or relative to ``path``'s folder."""
    relative = posixpath.join(posixpath.dirname(path), named)
    return target in (posixpath.normpath(named), posixpath.normpath(relative))


def stale_references(path: str, line: str, files: dict[str, str]) -> list[str]:
    stale = []
    for name, folder in files.items():
        if (path, f"{folder}/{name}") in NAME_AS_TEST_DATA:
            continue
        for found in re.finditer(rf"({PATH_CHARACTER}*){re.escape(name)}", line):
            named = found.group(0)
            if found.group(1) and not named.endswith(f"/{name}"):
                continue
            if not names_the_history_path(path, named, f"{folder}/{name}"):
                stale.append(name)
    return stale


def test_only_the_waves_at_the_root_keep_their_files_there() -> None:
    misplaced = [path for path in root_wave_files() if not kept_at_the_root(path)]
    assert not misplaced, (
        f"{misplaced}: a finished wave's files move to {HISTORY}/<wave>/ with git mv; "
        f"a wave that starts is added to ROOT_WAVES in {THIS_TEST}"
    )


def test_no_tracked_file_is_one_git_ignores() -> None:
    assert git("ls-files", "-ci", "--exclude-standard") == []


def test_the_history_holds_the_finished_waves() -> None:
    files = history_files()
    assert files
    assert not set(files) & set(root_wave_files())


def test_nothing_names_a_history_file_where_it_used_to_be() -> None:
    files = history_files()
    patterns = [argument for name in files for argument in ("-e", name)]
    hits = git("grep", "-I", "-n", "-F", *patterns, "--", ".", f":!{HISTORY}/*/*")
    findings = []
    for hit in hits:
        path, number, line = hit.split(":", 2)
        if running_wave_file(path):
            continue
        findings += [f"{path}:{number} {name}" for name in stale_references(path, line, files)]
    assert not findings, (
        f"{findings}: name each one by its path under {HISTORY}/<wave>/, "
        "from the repository root or relative to the file for a link"
    )


def test_every_link_to_the_history_resolves() -> None:
    files = history_files()
    broken = []
    for path in git("ls-files", "--", "*.md"):
        if running_wave_file(path):
            continue
        text = (ROOT / path).read_text(encoding="utf-8")
        for target in MARKDOWN_LINK.findall(text):
            if URL_SCHEME.match(target) or target.startswith("/"):
                continue
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
            name = posixpath.basename(resolved)
            in_history = resolved.startswith(f"{HISTORY}/") or path.startswith(f"{HISTORY}/")
            if (in_history or name in files) and not (ROOT / resolved).exists():
                broken.append(f"{path}: {target}")
    assert not broken, f"{broken}: a link in or to the history resolves to a tracked file"


def test_the_history_readme_lists_every_wave() -> None:
    readme = (ROOT / HISTORY / "README.md").read_text(encoding="utf-8")
    folders = sorted({posixpath.basename(folder) for folder in history_files().values()})
    missing = [folder for folder in folders if f"]({folder}/)" not in readme]
    assert not missing, f"{HISTORY}/README.md has no line for {missing}"
    for wave, state in ROOT_WAVES.items():
        assert wave in readme, f"{HISTORY}/README.md names {wave} ({state}) at the root"


SAMPLE_FILES: Final = {
    "SAMPLE_BACKLOG.md": "docs/history/sample",
    "notes.txt": "docs/history/sample",
}


@pytest.mark.parametrize(
    ("path", "line", "stale"),
    [
        ("docs/runbook.md", "see `SAMPLE_BACKLOG.md` section 0", ["SAMPLE_BACKLOG.md"]),
        ("docs/runbook.md", "[plan](../SAMPLE_BACKLOG.md)", ["SAMPLE_BACKLOG.md"]),
        ("apps/x.py", 'PLAN = REPO / "SAMPLE_BACKLOG.md"', ["SAMPLE_BACKLOG.md"]),
        ("apps/x.py", "var/orchestration/handoffs/notes.txt", ["notes.txt"]),
        ("apps/x.py", "docs/history/other/SAMPLE_BACKLOG.md", ["SAMPLE_BACKLOG.md"]),
        ("apps/x.py", "``docs/history/sample/SAMPLE_BACKLOG.md`` section 5", []),
        ("docs/runbook.md", "[plan](history/sample/SAMPLE_BACKLOG.md)", []),
        ("docs/history/README.md", "`sample/notes.txt`", []),
        ("apps/x.py", "OTHER_SAMPLE_BACKLOG.md", []),
    ],
)
def test_a_stale_reference_is_found(path: str, line: str, stale: list[str]) -> None:
    assert stale_references(path, line, SAMPLE_FILES) == stale
